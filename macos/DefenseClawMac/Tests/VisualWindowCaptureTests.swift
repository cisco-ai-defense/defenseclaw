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

import CoreGraphics
import CoreVideo
import Foundation

@main
struct VisualDisplayCaptureTests {
    static func main() {
        selectsDisplayInGlobalPointerCoordinates()
        copiesPaddedBGRAIntoOwnedRGBAImage()
        expect(VisualFrame(rgba: Data(count: 15), width: 2, height: 2).makeImage() == nil,
               "truncated RGBA does not produce a CGImage")
        print("Visual display capture tests passed")
    }

    private static func selectsDisplayInGlobalPointerCoordinates() {
        let screens = [
            CGRect(x: -1280, y: 120, width: 1280, height: 900),
            CGRect(x: 0, y: 0, width: 1920, height: 1080),
            CGRect(x: 160, y: -900, width: 1440, height: 900),
        ]
        func screenAt(_ x: CGFloat, _ y: CGFloat) -> Int? {
            VisualDisplayCapture.screenIndex(containing: CGPoint(x: x, y: y), in: screens)
        }
        expect(screenAt(-700, 500) == 0, "pointer is on the display left of the primary display")
        expect(screenAt(0, 500) == 1, "the shared edge belongs to the primary display")
        expect(screenAt(900, -450) == 2, "pointer is on the display below the primary display")
        expect(screenAt(-700, 10) == nil, "a gap in the screen layout has no fallback display")
        expect(VisualDisplayCapture.screenIndex(containing: .zero, in: []) == nil, "no connected displays")
    }

    private static func copiesPaddedBGRAIntoOwnedRGBAImage() {
        // Each row has two pixels followed by eight bytes of padding.
        var bgra: [UInt8] = [
            0, 0, 255, 255, 0, 255, 0, 255, 123, 123, 123, 123, 123, 123, 123, 123,
            255, 0, 0, 255, 0, 16, 96, 128, 243, 243, 243, 243, 243, 243, 243, 243,
        ]
        let frame = bgra.withUnsafeMutableBytes { storage -> VisualFrame in
            var buffer: CVPixelBuffer?
            let status = CVPixelBufferCreateWithBytes(
                nil, 2, 2, kCVPixelFormatType_32BGRA, storage.baseAddress!, 16, nil, nil, nil, &buffer
            )
            guard status == kCVReturnSuccess, let buffer, let frame = VisualFrame(copyingBGRA: buffer) else {
                fail("could not copy the native pixel buffer")
            }
            storage[2] = 0
            return frame
        }

        let expected = Data([255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 96, 16, 0, 128])
        expect(frame.width == 2 && frame.height == 2, "frame dimensions")
        expect(frame.rgba == expected, "frame keeps owned, top-down RGBA pixels without row padding")
        guard let image = frame.makeImage(), let bytes = image.dataProvider?.data else {
            fail("could not construct the image from the packed buffer")
        }
        expect(image.width == 2 && image.height == 2 && image.bytesPerRow == 8, "CGImage dimensions and stride")
        expect(image.alphaInfo == .premultipliedLast, "CGImage interprets the alpha byte last")
        expect(image.bitmapInfo.intersection(.byteOrderMask) == .byteOrder32Big, "CGImage interprets RGBA order")
        expect(bytes as Data == expected, "CGImage contains the same packed pixels")
    }

    private static func expect(_ condition: @autoclosure () -> Bool, _ label: String) {
        guard condition() else { fail(label) }
    }

    private static func fail(_ label: String) -> Never {
        fputs("FAILED: \(label)\n", stderr)
        exit(1)
    }
}
