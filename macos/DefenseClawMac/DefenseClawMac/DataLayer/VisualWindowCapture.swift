// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

import Accelerate
import AppKit
import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import ScreenCaptureKit

struct VisualDisplay: Equatable, Sendable {
    let id: CGDirectDisplayID
    let name: String
}

/// Immutable, tightly packed sRGB RGBA. Construct an image only when needed.
struct VisualFrame: Sendable {
    static let maximumDimension = 1_280

    let rgba: Data
    let width: Int
    let height: Int

    func makeImage() -> CGImage? {
        guard width > 0, height > 0, width <= Self.maximumDimension, height <= Self.maximumDimension,
              rgba.count == width * height * 4,
              let colorSpace = CGColorSpace(name: CGColorSpace.sRGB),
              let provider = CGDataProvider(data: rgba as CFData) else { return nil }

        return CGImage(
            width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32,
            bytesPerRow: width * 4, space: colorSpace,
            bitmapInfo: [.byteOrder32Big, CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue)],
            provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent
        )
    }
}

private enum VisualCaptureError: LocalizedError {
    case permissionRequired, displayUnavailable, alreadyCapturing, stopping, captureUnavailable, reviewPending

    var errorDescription: String? {
        switch self {
        case .permissionRequired:
            "Give DefenseClaw screen recording permission in System Settings, then try again."
        case .displayUnavailable:
            "The display under the pointer is unavailable."
        case .alreadyCapturing:
            "Stop the current visual monitoring session before starting another."
        case .stopping:
            "Wait for macOS to finish stopping the stream. If it stays busy, restart DefenseClaw."
        case .captureUnavailable:
            "macOS stopped providing frames. Restart monitoring to try again."
        case .reviewPending:
            "Finish the DefenseClaw action review before capturing a display."
        }
    }
}

@MainActor
final class VisualDisplayCapture {
    // SCStreamConfiguration's backgroundColor property does not retain its value.
    private static let backgroundColor = CGColor(gray: 0, alpha: 1)

    @MainActor
    private final class Session {
        let id: UUID
        let stream: SCStream
        let output: VisualCaptureOutput
        let permit: AuthenticatedActionReviewLock
        let startup: Task<Bool, Error>
        var reader: Task<Void, Never>?
        var teardown: Task<Bool, Never>?

        init(
            id: UUID, stream: SCStream, output: VisualCaptureOutput, permit: AuthenticatedActionReviewLock,
            mayStart: @escaping @MainActor () -> Bool
        ) {
            self.id = id
            self.stream = stream
            self.output = output
            self.permit = permit
            startup = Task {
                guard !Task.isCancelled, mayStart() else { return false }
                try await stream.startCapture()
                return true
            }
        }
    }

    private var session: Session?
    private var starting: UUID?
    private var generation = UUID()
    private let sampleQueue = DispatchQueue(label: "com.cisco.defenseclaw.visual-capture", qos: .userInitiated)

    static func displayUnderPointer() -> VisualDisplay? {
        let screens = NSScreen.screens
        let location = NSEvent.mouseLocation
        guard let index = screenIndex(containing: location, in: screens.map(\.frame)),
              let number = screens[index].deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber,
              number.uint32Value != 0, CGDisplayIsAsleep(number.uint32Value) == 0 else { return nil }
        return VisualDisplay(id: number.uint32Value, name: screens[index].localizedName)
    }

    nonisolated static func screenIndex(containing point: CGPoint, in frames: [CGRect]) -> Int? {
        frames.firstIndex(where: { $0.contains(point) })
    }

    func preview(display: VisualDisplay) async throws -> CGImage {
        guard session?.teardown == nil else { throw VisualCaptureError.stopping }
        guard let permit = AuthenticatedActionReviewLock.acquireCapture() else {
            throw VisualCaptureError.reviewPending
        }
        defer { withExtendedLifetime(permit) {} }
        guard CGPreflightScreenCaptureAccess() || CGRequestScreenCaptureAccess() else {
            throw VisualCaptureError.permissionRequired
        }
        let filter = try await contentFilter(for: display)
        let configuration = try Self.configuration(for: filter, longestSide: 512)
        try Task.checkCancellation()
        let image = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: configuration)
        try Task.checkCancellation()
        return image
    }

    func start(
        display: VisualDisplay,
        mayStart: @escaping @MainActor () -> Bool,
        onFrame: @escaping @MainActor (VisualFrame) -> Void,
        onError: @escaping @MainActor (Error) -> Void
    ) async throws {
        guard session?.teardown == nil else { throw VisualCaptureError.stopping }
        guard session == nil, starting == nil else { throw VisualCaptureError.alreadyCapturing }
        guard let permit = AuthenticatedActionReviewLock.acquireCapture() else {
            throw VisualCaptureError.reviewPending
        }
        // A stop can race the asynchronous start. Keep the permit until the
        // start returns and any stale stream has also been stopped.
        defer { withExtendedLifetime(permit) {} }
        let id = UUID()
        starting = id
        defer { if starting == id { starting = nil } }
        generation = id
        let filter = try await contentFilter(for: display)
        try Task.checkCancellation()
        guard generation == id, mayStart() else { throw CancellationError() }

        let configuration = try Self.configuration(for: filter, longestSide: VisualFrame.maximumDimension)
        let (frames, continuation) = AsyncThrowingStream<VisualFrame, Error>.makeStream(
            bufferingPolicy: .bufferingNewest(1)
        )
        let output = VisualCaptureOutput(continuation: continuation) { [weak self] in
            Task { @MainActor in
                guard let self, let session = self.session, session.id == id, session.teardown != nil else { return }
                await self.finishCapture(session)
            }
        }
        let stream = SCStream(filter: filter, configuration: configuration, delegate: output)
        try stream.addStreamOutput(output, type: .screen, sampleHandlerQueue: sampleQueue)
        let opened = Session(id: id, stream: stream, output: output, permit: permit) { [weak self] in
            self?.generation == id && mayStart() && !AuthenticatedActionReviewLock.reviewPending()
        }
        session = opened

        do {
            guard try await opened.startup.value else { throw CancellationError() }
            try Task.checkCancellation()
            guard generation == id else { throw CancellationError() }
        } catch {
            if generation == id {
                await stop()
            } else {
                await finishCapture(opened)
            }
            throw error
        }

        opened.reader = Task { [weak self] in
            do {
                for try await frame in frames {
                    guard self?.generation == id, !Task.isCancelled else { return }
                    if output.isActive { onFrame(frame) }
                }
            } catch {
                guard let self, self.generation == id, !Task.isCancelled else { return }
                onError(error)
                await self.stop()
            }
        }
    }

    func stop() async {
        generation = UUID()
        starting = nil
        guard let session else { return }
        await finishCapture(session)
    }

    private func finishCapture(_ session: Session) async {
        defer { withExtendedLifetime(session.permit) {} }
        if session.teardown == nil {
            session.output.finish()
            session.reader?.cancel()
            session.reader = nil
            let (stream, output, startup) = (session.stream, session.output, session.startup)
            session.teardown = Task { [sampleQueue] in
                // A late start must settle before this one shared teardown runs.
                let result = await startup.result
                let detached = (try? stream.removeStreamOutput(output, type: .screen)) != nil
                let stopped: Bool
                if case .success(false) = result {
                    stopped = true // The SDK start was never invoked.
                } else {
                    stopped = (try? await stream.stopCapture()) != nil
                }
                // A callback that already started can still be copying a frame.
                await withCheckedContinuation { (drained: CheckedContinuation<Void, Never>) in
                    sampleQueue.async { drained.resume() }
                }
                return detached || stopped
            }
        }
        // Keep the session's lease if neither the stream nor its delivery path is confirmed closed.
        let finished = await session.teardown?.value
        if self.session === session, finished == true || session.output.didTerminate {
            self.session = nil
        }
    }

    private func contentFilter(for selection: VisualDisplay) async throws -> SCContentFilter {
        guard CGPreflightScreenCaptureAccess() else { throw VisualCaptureError.permissionRequired }
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        guard let display = content.displays.first(where: { $0.displayID == selection.id }) else {
            throw VisualCaptureError.displayUnavailable
        }
        return SCContentFilter(display: display, excludingWindows: [])
    }

    private static func configuration(for filter: SCContentFilter, longestSide: Int) throws -> SCStreamConfiguration {
        let size = filter.contentRect.size
        let sourceLongestSide = max(size.width, size.height)
        guard size.width.isFinite, size.height.isFinite, size.width > 0, size.height > 0 else {
            throw VisualCaptureError.displayUnavailable
        }

        let scale = min(max(1, CGFloat(filter.pointPixelScale)), CGFloat(longestSide) / sourceLongestSide)
        let configuration = SCStreamConfiguration()
        configuration.width = max(2, Int((size.width * scale).rounded()))
        configuration.height = max(2, Int((size.height * scale).rounded()))
        configuration.minimumFrameInterval = CMTime(value: 1, timescale: 20)
        configuration.queueDepth = 3
        configuration.pixelFormat = kCVPixelFormatType_32BGRA
        configuration.colorSpaceName = CGColorSpace.sRGB
        configuration.backgroundColor = backgroundColor
        configuration.preservesAspectRatio = true
        configuration.scalesToFit = true
        configuration.showsCursor = false
        configuration.capturesAudio = false
        return configuration
    }
}

/// ScreenCaptureKit calls this from its delivery queues. The lock guards terminal state.
private final class VisualCaptureOutput: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    private let continuation: AsyncThrowingStream<VisualFrame, Error>.Continuation
    private let onTermination: @Sendable () -> Void
    private let lock = NSLock()
    private var active = true
    private var terminated = false

    init(continuation: AsyncThrowingStream<VisualFrame, Error>.Continuation, onTermination: @escaping @Sendable () -> Void) {
        self.continuation = continuation
        self.onTermination = onTermination
    }

    var isActive: Bool { lock.withLock { active } }
    var didTerminate: Bool { lock.withLock { terminated } }

    func finish(throwing error: Error? = nil) {
        lock.withLock { active = false }
        continuation.finish(throwing: error)
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        terminate(reporting: VisualCaptureError.captureUnavailable)
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen, sampleBuffer.isValid,
              let attachment = (CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false)
                  as? [[SCStreamFrameInfo: Any]])?.first,
              let rawStatus = attachment[.status] as? Int,
              let status = SCFrameStatus(rawValue: rawStatus) else { return }

        switch status {
        case .idle:
            return
        case .blank, .suspended:
            finish(throwing: VisualCaptureError.displayUnavailable)
        case .stopped:
            terminate(reporting: VisualCaptureError.displayUnavailable)
        case .complete, .started:
            guard isActive, let pixelBuffer = sampleBuffer.imageBuffer,
                  let frame = VisualFrame(copyingBGRA: pixelBuffer) else { return }
            continuation.yield(frame)
        @unknown default:
            return
        }
    }

    private func terminate(reporting error: VisualCaptureError) {
        let notify = lock.withLock {
            guard !terminated else { return false }
            terminated = true
            active = false
            return true
        }
        if notify {
            continuation.finish(throwing: error)
            onTermination()
        }
    }
}

extension VisualFrame {
    init?(copyingBGRA buffer: CVPixelBuffer) {
        guard CVPixelBufferGetPixelFormatType(buffer) == kCVPixelFormatType_32BGRA,
              CVPixelBufferLockBaseAddress(buffer, .readOnly) == kCVReturnSuccess else { return nil }
        defer { CVPixelBufferUnlockBaseAddress(buffer, .readOnly) }

        let width = CVPixelBufferGetWidth(buffer)
        let height = CVPixelBufferGetHeight(buffer)
        guard width > 0, width <= VisualFrame.maximumDimension,
              height > 0, height <= VisualFrame.maximumDimension,
              let baseAddress = CVPixelBufferGetBaseAddress(buffer) else { return nil }

        let rowBytes = width * 4
        var source = vImage_Buffer(
            data: baseAddress, height: vImagePixelCount(height), width: vImagePixelCount(width),
            rowBytes: CVPixelBufferGetBytesPerRow(buffer)
        )
        var rgba = Data(count: rowBytes * height)
        let result = rgba.withUnsafeMutableBytes { storage -> vImage_Error in
            var destination = vImage_Buffer(
                data: storage.baseAddress, height: source.height, width: source.width, rowBytes: rowBytes
            )
            let bgraToRGBA: [UInt8] = [2, 1, 0, 3]
            return vImagePermuteChannels_ARGB8888(&source, &destination, bgraToRGBA, vImage_Flags(kvImageNoFlags))
        }
        guard result == kvImageNoError else { return nil }
        self.init(rgba: rgba, width: width, height: height)
    }
}
