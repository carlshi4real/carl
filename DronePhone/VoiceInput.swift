import AVFoundation
import Speech
import SwiftUI

enum VoiceCommand: String {
    case forward = "向前"
    case backward = "向后"
    case stop = "停止"

    init?(transcript: String) {
        let text = transcript.trimmingCharacters(in: .whitespacesAndNewlines.union(.punctuationCharacters))
            .components(separatedBy: .whitespacesAndNewlines).joined()
        switch text {
        case "向前", "前进": self = .forward
        case "向后", "后退": self = .backward
        case "停止", "停": self = .stop
        default: return nil
        }
    }
}

final class VoiceInput: ObservableObject {
    @Published private(set) var ready = false
    @Published private(set) var asking = false
    @Published private(set) var status = "可单独试说向前、向后或停止"
    private let recognizer = SFSpeechRecognizer(locale: Locale(identifier: "zh-CN"))
    private let engine = AVAudioEngine()
    private var request: SFSpeechAudioBufferRecognitionRequest?
    private var task: SFSpeechRecognitionTask?
    private var token: UUID?
    private var timeout: DispatchWorkItem?
    private var capturing = false
    private var finalWhileHeld: String?
    private var completion: ((VoiceCommand) -> String)?

    func authorize() {
        guard !asking else { return }
        asking = true
        SFSpeechRecognizer.requestAuthorization { permission in
            guard permission == .authorized else {
                DispatchQueue.main.async {
                    self.asking = false
                    self.status = "请在系统设置中允许语音识别"
                }
                return
            }
            AVAudioSession.sharedInstance().requestRecordPermission { allowed in
                DispatchQueue.main.async {
                    self.ready = allowed
                    self.asking = false
                    self.status = allowed ? "按住说一句，松开后确认" : "请在系统设置中允许麦克风"
                }
            }
        }
    }

    func begin(_ completion: @escaping (VoiceCommand) -> String) {
        guard ready, token == nil else { return }
        guard let recognizer, recognizer.isAvailable else {
            status = "中文语音识别暂不可用，请检查网络与系统设置"
            return
        }
        let id = UUID()
        token = id
        self.completion = completion
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.record, mode: .measurement)
            try session.setActive(true)
            let node = engine.inputNode
            let format = node.outputFormat(forBus: 0)
            guard format.sampleRate > 0, format.channelCount > 0 else {
                cancel("未找到可用麦克风")
                return
            }
            let input = SFSpeechAudioBufferRecognitionRequest()
            input.shouldReportPartialResults = false
            input.contextualStrings = ["向前", "前进", "向后", "后退", "停止"]
            request = input
            node.installTap(onBus: 0, bufferSize: 1024, format: format) { buffer, _ in input.append(buffer) }
            capturing = true
            engine.prepare()
            try engine.start()
            task = recognizer.recognitionTask(with: input) { result, error in
                let final = result?.isFinal == true ? result?.bestTranscription.formattedString : nil
                DispatchQueue.main.async {
                    guard self.token == id else { return }
                    if let final {
                        if self.capturing { self.finalWhileHeld = final }
                        else { self.finish(final) }
                    } else if error != nil && self.finalWhileHeld == nil {
                        self.cancel("识别失败，请重试")
                    }
                }
            }
            status = "正在听，松开后确认"
            expire(id, after: 6)
        } catch { cancel("麦克风启动失败，请检查权限") }
    }

    func end() {
        guard let id = token, capturing else { return }
        stopCapture()
        if let text = finalWhileHeld { finish(text); return }
        status = "正在确认口令"
        expire(id, after: 3)
    }

    private func expire(_ id: UUID, after seconds: Double) {
        timeout?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.token == id else { return }
            self.cancel("本次识别超时，请重新按住说话")
        }
        timeout = work
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: work)
    }

    private func stopCapture() {
        guard capturing else { return }
        capturing = false
        engine.stop()
        engine.inputNode.removeTap(onBus: 0)
        request?.endAudio()
    }

    private func finish(_ text: String) {
        let callback = completion
        cancel()
        guard let command = VoiceCommand(transcript: text) else {
            status = "未匹配口令「\(text)」"
            return
        }
        status = callback?(command) ?? "识别到「\(command.rawValue)」"
    }

    func cancel(_ reason: String = "本次录音已结束") {
        guard token != nil else { return }
        token = nil
        timeout?.cancel()
        timeout = nil
        stopCapture()
        task?.cancel()
        task = nil
        request = nil
        completion = nil
        finalWhileHeld = nil
        try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        status = reason
    }
}

struct VoicePanel: View {
    @ObservedObject var link: DroneLink
    @StateObject private var input = VoiceInput()
    @State private var pressed = false
    @Environment(\.scenePhase) private var phase

    var body: some View {
        VStack(spacing: 4) {
            Text(input.status).font(.footnote)
            if input.ready {
                Text("按住说话").font(.headline).padding(10)
                    .background(Color.accentColor.opacity(pressed ? 0.35 : 0.15))
                    .cornerRadius(8)
                    .gesture(DragGesture(minimumDistance: 0)
                        .onChanged { _ in
                            guard !pressed else { return }
                            pressed = true
                            let controlling = link.allowsVoice
                            input.begin { cmd in
                                guard controlling, link.applyVoice(cmd) else {
                                    return "识别到「\(cmd.rawValue)」· 仅试读"
                                }
                                return "「\(cmd.rawValue)」已交给摇杆控制"
                            }
                        }
                        .onEnded { _ in pressed = false; input.end() })
            } else {
                Button("启用中文语音") { input.authorize() }.disabled(input.asking)
            }
        }
        .onChange(of: phase) { if $0 != .active { pressed = false; input.cancel() } }
        .onChange(of: link.allowsVoice) { _ in input.cancel() }
        .onDisappear { pressed = false; input.cancel() }
    }
}
