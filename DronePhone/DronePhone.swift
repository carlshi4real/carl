import SwiftUI
import CoreBluetooth
import CryptoKit
import Security
import UniformTypeIdentifiers
import UIKit

struct Pairing: Codable {
    let name: String
    let code: String
    let key: String
    let version: Int

    var bytes: [UInt8]? {
        let chars = Array(key.utf8)
        guard version == 1, chars.count == 32 else { return nil }
        let values = stride(from: 0, to: 32, by: 2).compactMap {
            UInt8(String(decoding: chars[$0..<$0 + 2], as: UTF8.self), radix: 16)
        }
        return values.count == 16 ? values : nil
    }
}

enum Vault {
    static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "com.carlshi.drone.ios", kSecAttrAccount as String: account]
    }
    static func read(_ account: String) throws -> Data? {
        var q = query(account)
        q[kSecReturnData as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data else { throw Failure.storage }
        return data
    }
    static func save(_ data: Data, _ account: String) throws {
        let q = query(account)
        let attributes = [kSecValueData as String: data]
        var status = SecItemUpdate(q as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var item = q
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            status = SecItemAdd(item as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw Failure.storage }
    }
    enum Failure: Error { case storage }
}

final class DroneLink: NSObject, ObservableObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    @Published private(set) var devices: [CBPeripheral] = []
    @Published private(set) var message = "导入配对文件，再扫描无人机"
    @Published private(set) var pairing: Pairing?
    @Published private(set) var live = false
    @Published private(set) var flags: UInt8 = 0
    @Published private(set) var telemetry = "等待认证回传"
    private lazy var central = CBCentralManager(delegate: self, queue: .main)
    private let service = CBUUID(string: "FFF0")
    private let receiveID = CBUUID(string: "FFF1")
    private let writeID = CBUUID(string: "FFF2")
    private var peripheral: CBPeripheral?
    private var writer: CBCharacteristic?
    private var context = SL_Context()
    private var frame: [UInt8] = []
    private var inFrame = false
    private var active = false
    private var pending: UInt8 = 0
    private var chunks: [Data] = []
    private var writing = false
    private var started = 0.0
    private var last = 0.0
    private var timer: Timer?
    var left = CGPoint.zero
    var right = CGPoint.zero { didSet { voiceUntil = 0 } }
    private var voiceUntil = 0.0
    private var voiceY: CGFloat = 0
    var allowsVoice: Bool { live && owner && run != 0 && !landing && bench }

    func applyVoice(_ command: VoiceCommand) -> Bool {
        guard allowsVoice, right == .zero, pending == 0 else { return false }
        switch command {
        case .forward: voiceY = -0.25
        case .backward: voiceY = 0.25
        case .stop: voiceY = 0
        }
        voiceUntil = ProcessInfo.processInfo.systemUptime + 0.4
        return true
    }
    var bench = false
    var owner: Bool { flags & 1 != 0 }
    var run: UInt8 { (flags >> 1) & 3 }
    var landing: Bool { flags & 8 != 0 }

    override init() {
        super.init()
        if let data = try? Vault.read("pairing") {
            pairing = try? JSONDecoder().decode(Pairing.self, from: data)
        }
        timer = Timer(timeInterval: 0.1, repeats: true) { [weak self] _ in self?.tick() }
        if let timer { RunLoop.main.add(timer, forMode: .common) }
    }

    @Published var importNotice: String?

    func importPairing(_ url: URL) {
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        do {
            let input = try FileHandle(forReadingFrom: url)
            defer { try? input.close() }
            let data = try input.read(upToCount: 4097) ?? Data()
            guard data.count <= 4096 else { throw Vault.Failure.storage }
            let clean = data.starts(with: [0xEF, 0xBB, 0xBF]) ? Data(data.dropFirst(3)) : data
            let config = try JSONDecoder().decode(Pairing.self, from: clean)
            guard config.bytes != nil else { throw Vault.Failure.storage }
            do { try Vault.save(clean, "pairing") } catch {
                importNotice = "文件读取成功，但无法保存到钥匙串。请检查安装包签名后重新安装。"; return
            }
            pairing = config
            disconnect("配置已导入")
            importNotice = "已导入 "+config.name+"，识别码 "+config.code+"。现在可以扫描蓝牙。"
        } catch {
            message = "无法导入配对文件"
            importNotice = "导入失败。请选择解压后的 phone-provision.json，确认文件已下载到手机。错误："+error.localizedDescription
        }
    }

    func scan() {
        guard pairing != nil else { message = "请先导入配对文件"; return }
        guard central.state == .poweredOn else { message = "请开启蓝牙并允许访问"; return }
        disconnect("正在扫描")
        devices.removeAll()
        central.scanForPeripherals(withServices: nil)
    }
    func connect(_ device: CBPeripheral) {
        disconnect("正在连接")
        peripheral = device
        device.delegate = self
        started = ProcessInfo.processInfo.systemUptime
        central.connect(device)
    }
    func disconnect(_ reason: String = "已断开") {
        let old = peripheral
        peripheral = nil
        if central.isScanning { central.stopScan() }
        if let old { central.cancelPeripheralConnection(old) }
        writer = nil
        context = SL_Context()
        active = false
        live = false
        flags = 0
        pending = 0
        started = 0
        last = 0
        frame.removeAll()
        chunks.removeAll()
        inFrame = false
        writing = false
        center()
        telemetry = "等待认证回传"
        message = reason
    }
    func center() { left = .zero; right = .zero }
    func command(_ code: UInt8) {
        guard live else { return }
        center()
        pending = code
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        if central.state != .poweredOn, peripheral != nil { disconnect("蓝牙不可用") }
    }
    func centralManager(_ central: CBCentralManager, didDiscover p: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        if !devices.contains(where: { $0.identifier == p.identifier }) { devices.append(p) }
    }
    func centralManager(_ central: CBCentralManager, didConnect p: CBPeripheral) {
        guard p === peripheral else { return }
        p.discoverServices([service])
    }
    func centralManager(_ central: CBCentralManager, didFailToConnect p: CBPeripheral, error: Error?) {
        if p === peripheral { disconnect("连接失败") }
    }
    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral p: CBPeripheral, error: Error?) {
        if p === peripheral { disconnect("蓝牙已断开") }
    }
    func peripheral(_ p: CBPeripheral, didDiscoverServices error: Error?) {
        guard p === peripheral else { return }
        guard error == nil, let s = p.services?.first(where: { $0.uuid == service }) else {
            disconnect("未找到无人机蓝牙服务"); return
        }
        p.discoverCharacteristics([receiveID, writeID], for: s)
    }
    func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor s: CBService, error: Error?) {
        guard p === peripheral else { return }
        guard error == nil, let chars = s.characteristics,
              let tx = chars.first(where: { $0.uuid == writeID }),
              tx.properties.contains(.write) || tx.properties.contains(.writeWithoutResponse),
              let rx = chars.first(where: { $0.uuid == receiveID }) else {
            disconnect("蓝牙收发通道不可用"); return
        }
        writer = tx
        p.setNotifyValue(true, for: rx)
    }
    func peripheral(_ p: CBPeripheral, didUpdateNotificationStateFor c: CBCharacteristic, error: Error?) {
        guard p === peripheral, c.uuid == receiveID, !active else { return }
        guard error == nil, c.isNotifying, let key = pairing?.bytes else {
            disconnect("无法开启蓝牙回传"); return
        }
        do {
            let id = SHA256.hash(data: Data(key)).map { String(format: "%02x", $0) }.joined()
            let stored = try Vault.read("boot." + id)
            let previous = stored.flatMap { UInt32(String(decoding: $0, as: UTF8.self)) }
            guard stored == nil || previous != nil else { throw Vault.Failure.storage }
            let base = previous ?? 0x7fff_ffff
            guard base >= 0x7fff_ffff, base < UInt32.max else { throw Vault.Failure.storage }
            let boot = base + 1
            try Vault.save(Data(String(boot).utf8), "boot." + id)
            guard SL_Init(&context, key, boot) == 1 else { throw Vault.Failure.storage }
            started = ProcessInfo.processInfo.systemUptime
            active = true
            message = "正在认证"
        } catch { disconnect("无法保存安全会话编号") }
    }

    func peripheral(_ p: CBPeripheral, didUpdateValueFor c: CBCharacteristic, error: Error?) {
        guard p === peripheral, active, c.uuid == receiveID, error == nil, let data = c.value else { return }
        for byte in data {
            if byte == 91 { frame.removeAll(keepingCapacity: true); inFrame = true; continue }
            guard inFrame else { continue }
            if byte == 93 {
                inFrame = false
                if frame.count == 64 { acceptFrame() }
            } else if frame.count < 64, (48...57).contains(byte) || (65...70).contains(byte) || (97...102).contains(byte) {
                frame.append(byte)
            } else { inFrame = false }
        }
    }
    private func acceptFrame() {
        let packet = stride(from: 0, to: 64, by: 2).compactMap {
            UInt8(String(decoding: frame[$0..<$0 + 2], as: UTF8.self), radix: 16)
        }
        var payload = [UInt8](repeating: 0, count: 15)
        guard packet.count == 32, SL_RemoteReceive(&context, packet, &payload) == 1 else { return }
        flags = payload[14]
        last = ProcessInfo.processInfo.systemUptime
        live = true
        if (pending == 9 && owner) || (pending == 10 && !owner) ||
            (pending == 1 && run != 0) || (pending == 2 && run == 0) ||
            (pending == 11 && landing) { pending = 0 }
        let volts = Double(UInt16(payload[2]) | (UInt16(payload[3]) << 8)) / 1000
        let height = (0..<4).reduce(UInt32(0)) { $0 | (UInt32(payload[10 + $1]) << (8 * $1)) }
        telemetry = String(format: "%.2f V · 高度 %d cm", volts, Int32(bitPattern: height))
        message = landing ? "降落保护已触发" : "LIVE · 加密认证正常"
    }

    private func tick() {
        let now = ProcessInfo.processInfo.systemUptime
        if last != 0, now - last > 1 { disconnect("认证回传超时"); return }
        if started != 0, last == 0, now - started > 10 { disconnect("连接或认证超时"); return }
        guard active, let p = peripheral, let writer, !writing, chunks.isEmpty else { return }
        let move = allowsVoice
        if !move { voiceUntil = 0 }
        let pitchY = now < voiceUntil ? voiceY : right.y
        func axis(_ value: CGFloat, _ scale: CGFloat) -> UInt8 {
            UInt8(bitPattern: Int8((max(-1, min(1, value)) * scale).rounded()))
        }
        let control: [UInt8] = move
            ? [0x11, axis(left.x, 30), axis(-left.y, 40), axis(right.x, 20), axis(-pitchY, 20), pending]
            : [0x11, 0, 0, 0, 0, pending]
        var packet = [UInt8](repeating: 0, count: 32)
        guard SL_RemoteBuild(&context, control, &packet) == 1 else { disconnect("会话已失效"); return }
        let wire = Array(("[" + packet.map { String(format: "%02X", $0) }.joined() + "]").utf8)
        let type: CBCharacteristicWriteType = writer.properties.contains(.write) ? .withResponse : .withoutResponse
        let limit = p.maximumWriteValueLength(for: type)
        guard limit > 0 else { disconnect("蓝牙写入不可用"); return }
        chunks = stride(from: 0, to: wire.count, by: limit).map { Data(wire[$0..<min($0 + limit, wire.count)]) }
        flush()
    }
    private func flush() {
        guard let p = peripheral, let writer, !writing else { return }
        let type: CBCharacteristicWriteType = writer.properties.contains(.write) ? .withResponse : .withoutResponse
        while !chunks.isEmpty {
            if type == .withoutResponse, !p.canSendWriteWithoutResponse { return }
            writing = type == .withResponse
            p.writeValue(chunks.removeFirst(), for: writer, type: type)
            if writing { return }
        }
    }
    func peripheralIsReady(toSendWriteWithoutResponse p: CBPeripheral) {
        if p === peripheral { flush() }
    }
    func peripheral(_ p: CBPeripheral, didWriteValueFor c: CBCharacteristic, error: Error?) {
        guard p === peripheral, c.uuid == writeID else { return }
        if error != nil { disconnect("蓝牙写入失败"); return }
        writing = false
        flush()
    }
}

@main
struct DronePhoneApp: App {
    var body: some Scene { WindowGroup { DroneView() } }
}

struct DroneView: View {
    @StateObject private var link = DroneLink()
    @Environment(\.scenePhase) private var phase
    @State private var page = 0
    @State private var importer = false
    @State private var bench = false
    @State private var confirm: UInt8?
    @State private var sharing: UIImage?
    var body: some View {
        VStack(spacing: 10) {
            Text(link.pairing.map { "\($0.name) · \($0.code)" } ?? "无人机蓝牙控制").font(.headline)
            Text(link.message).foregroundStyle(link.live ? Color.green : Color.gray)
            Picker("页面", selection: $page) {
                Text("配对页").tag(0)
                Text("控制页").tag(1)
            }.pickerStyle(.segmented)
            Button("保存或分享页面截图") { capture() }.disabled(link.run != 0)
            if page == 0 {
                Button("导入配对文件") { importer = true }.disabled(link.run != 0)
                Button("扫描蓝牙设备") { link.scan() }.disabled(link.run != 0)
                Button("断开连接") { link.disconnect() }.disabled(link.run != 0)
                List(link.devices, id: \.identifier) { device in
                    Button(device.name ?? "未命名设备 \(device.identifier.uuidString.prefix(8))") {
                        link.connect(device)
                    }.disabled(link.run != 0)
                }
            } else {
                VoicePanel(link: link)
                Text(link.telemetry)
                Text("控制权 \(link.owner ? "手机" : "遥控器") · \(link.run == 0 ? "锁定" : link.run == 1 ? "就绪" : "运行")")
                Toggle("已拆桨，进行地面测试", isOn: $bench)
                HStack {
                    Button("手机接管") { link.command(9) }.disabled(!link.live || link.run != 0 || link.owner)
                    Button("交还遥控器") { link.command(10) }.disabled(!link.live || link.run != 0 || !link.owner)
                }
                HStack {
                    Button("解锁") { confirm = 1 }.disabled(!link.live || !bench || !link.owner || link.run != 0 || link.landing)
                    Button("降落") { link.command(11) }.disabled(!link.live || !link.owner || link.run == 0)
                    Button("紧急停机", role: .destructive) { confirm = 2 }.disabled(!link.live || !link.owner || link.run == 0)
                }
                HStack {
                    Stick(label: "升降 / 转向", enabled: sticksEnabled) { link.left = $0 }
                    Stick(label: "前后 / 左右", enabled: sticksEnabled) { link.right = $0 }
                }
                Text("松手回中。切到后台会断开连接。").font(.footnote)
                Spacer()
            }
        }
        .padding()
        .sheet(isPresented: $importer) {
            PairingPicker { result in
                importer = false
                switch result {
                case .success(let url): link.importPairing(url)
                case .failure(let error): link.importNotice = "选择文件失败："+error.localizedDescription
                }
            }
        }
        .alert("配置导入", isPresented: Binding(get: { link.importNotice != nil }, set: { if !$0 { link.importNotice = nil } })) {
            Button("确定") { link.importNotice = nil }
        } message: { Text(link.importNotice ?? "") }
        .onChange(of: page) { _ in link.center() }
        .onChange(of: bench) { enabled in link.bench = enabled; link.center() }
        .onChange(of: phase) { state in
            UIApplication.shared.isIdleTimerDisabled = state == .active
            if state != .active { link.disconnect() }
        }
        .onAppear { UIApplication.shared.isIdleTimerDisabled = true }
        .confirmationDialog(confirm == 2 ? "确认立即停止电机？" : "确认已拆桨并准备解锁？",
                            isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } }),
                            presenting: confirm) { code in
            Button("确认", role: code == 2 ? .destructive : nil) { link.command(code) }
        }
        .sheet(isPresented: Binding(get: { sharing != nil }, set: { if !$0 { sharing = nil } })) {
            if let sharing { ShareImage(image: sharing) }
        }
    }
    private var sticksEnabled: Bool { link.live && link.owner && link.run != 0 && !link.landing && bench }
    private func capture() {
        let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            .first { $0.activationState == .foregroundActive }
        guard let window = scene?.windows.first(where: { $0.isKeyWindow }) else { return }
        sharing = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            window.drawHierarchy(in: window.bounds, afterScreenUpdates: false)
        }
    }
}

struct Stick: View {
    let label: String
    let enabled: Bool
    let update: (CGPoint) -> Void
    @GestureState private var touching = false
    @State private var point = CGPoint.zero
    var body: some View {
        VStack {
            Text(label).font(.caption)
            GeometryReader { geo in
                let radius = min(geo.size.width, geo.size.height) * 0.36
                ZStack {
                    Circle().fill(Color.gray.opacity(0.2))
                    Circle().fill(enabled ? Color.blue : Color.gray).frame(width: 30, height: 30)
                        .offset(x: point.x * radius, y: point.y * radius)
                }
                .contentShape(Rectangle())
                .gesture(DragGesture(minimumDistance: 0)
                    .updating($touching) { _, state, _ in state = true }
                    .onChanged { drag in
                        guard enabled, radius > 0 else { return }
                        let x = (drag.location.x - geo.size.width / 2) / radius
                        let y = (drag.location.y - geo.size.height / 2) / radius
                        let norm = max(1, hypot(x, y))
                        point = CGPoint(x: x / norm, y: y / norm)
                        update(point)
                    })
            }.aspectRatio(1, contentMode: .fit)
        }
        .allowsHitTesting(enabled)
        .onChange(of: touching) { if !$0 { reset() } }
        .onChange(of: enabled) { if !$0 { reset() } }
        .onDisappear { reset() }
    }
    private func reset() { point = .zero; update(.zero) }
}

struct ShareImage: UIViewControllerRepresentable {
    let image: UIImage
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [image], applicationActivities: nil)
    }
    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}


struct PairingPicker: UIViewControllerRepresentable {
    let completion: (Result<URL, Error>) -> Void
    func makeCoordinator() -> Coordinator { Coordinator(completion) }
    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.data], asCopy: true)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }
    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}
    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let completion: (Result<URL, Error>) -> Void
        init(_ completion: @escaping (Result<URL, Error>) -> Void) { self.completion = completion }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            if let url = urls.first { completion(.success(url)) }
        }
    }
}
