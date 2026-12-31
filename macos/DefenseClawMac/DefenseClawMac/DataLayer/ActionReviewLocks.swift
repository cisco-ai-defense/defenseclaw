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

import Darwin
import Foundation

final class AuthenticatedActionReviewLock: Sendable {
    static let filename = "com.cisco.defenseclaw.action-review.lock"
    static let captureFilename = "com.cisco.defenseclaw.screen-capture.lock"
    private let descriptor: Int32

    private init(descriptor: Int32) { self.descriptor = descriptor }

    deinit { close(descriptor) }

    static func acquire() -> AuthenticatedActionReviewLock? {
        cacheDirectory.flatMap { acquire(in: $0) }
    }

    static func acquireCapture() -> AuthenticatedActionReviewLock? {
        cacheDirectory.flatMap { acquireCapture(in: $0) }
    }

    static func reviewPending() -> Bool {
        cacheDirectory.map { reviewPending(in: $0) } ?? true
    }

    /// The caller holds the exclusive review reservation while waiting and through the review.
    static func awaitCaptureQuiescence() -> AuthenticatedActionReviewLock? {
        cacheDirectory.flatMap { awaitCaptureQuiescence(in: $0) }
    }

    static func acquire(in directory: URL) -> AuthenticatedActionReviewLock? {
        lock(filename, in: directory, mode: LOCK_EX)
    }

    static func acquireCapture(in directory: URL) -> AuthenticatedActionReviewLock? {
        // Take the lease first, so a review that starts after the probe waits for this capture.
        guard let lease = lock(captureFilename, in: directory, mode: LOCK_SH),
              !reviewPending(in: directory) else { return nil }
        return lease
    }

    static func reviewPending(in directory: URL) -> Bool {
        lock(filename, in: directory, mode: LOCK_SH) == nil
    }

    static func awaitCaptureQuiescence(
        in directory: URL, timeout: Duration = .seconds(2)
    ) -> AuthenticatedActionReviewLock? {
        let deadline = timeout > .zero ? ContinuousClock.now.advanced(by: timeout) : nil
        return lock(captureFilename, in: directory, mode: LOCK_EX, deadline: deadline)
    }

    private static var cacheDirectory: URL? {
        // The login user's cache directory is independent of the hook's TMPDIR.
        var path = [CChar](repeating: 0, count: Int(PATH_MAX))
        let length = confstr(_CS_DARWIN_USER_CACHE_DIR, &path, path.count)
        guard length > 1, length <= path.count else { return nil }
        let directory = String(decoding: path.prefix(length - 1).map(UInt8.init(bitPattern:)), as: UTF8.self)
        return URL(fileURLWithPath: directory, isDirectory: true)
    }

    private static func lock(
        _ filename: String, in directory: URL, mode: Int32, deadline: ContinuousClock.Instant? = nil
    ) -> AuthenticatedActionReviewLock? {
        let parent = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { return nil }
        defer { close(parent) }

        var metadata = stat()
        guard fstat(parent, &metadata) == 0, metadata.st_uid == geteuid(), metadata.st_mode & 0o077 == 0 else { return nil }
        let descriptor = openat(parent, filename, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard descriptor >= 0 else { return nil }
        let lease = AuthenticatedActionReviewLock(descriptor: descriptor)
        guard fstat(descriptor, &metadata) == 0,
              metadata.st_mode & S_IFMT == S_IFREG,
              metadata.st_uid == geteuid(), metadata.st_nlink == 1, metadata.st_mode & 0o077 == 0 else { return nil }

        while flock(descriptor, mode | LOCK_NB) != 0 {
            guard errno == EWOULDBLOCK, let deadline, ContinuousClock.now < deadline else { return nil }
            Thread.sleep(forTimeInterval: 0.02)
        }
        var current = stat()
        guard deadline.map({ ContinuousClock.now < $0 }) ?? true,
              fstatat(parent, filename, &current, AT_SYMLINK_NOFOLLOW) == 0,
              current.st_dev == metadata.st_dev, current.st_ino == metadata.st_ino else { return nil }

        // Keep the file in place so every process locks the same inode.
        return lease
    }
}
