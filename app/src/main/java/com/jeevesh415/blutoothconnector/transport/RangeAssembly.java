package com.jeevesh415.blutoothconnector.transport;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * Shared assembly point for split transfers. Ranges may arrive out of order
 * from internet and LAN paths. The file is finalized only after every byte is
 * present and the whole-file SHA-256 matches.
 */
public final class RangeAssembly {
    private RangeAssembly() {}

    public static String sanitize(String name) {
        if (name == null) return "received.bin";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
                out.append(c);
            } else {
                out.append('_');
            }
        }
        return out.length() == 0 ? "received.bin" : out.toString();
    }

    public static String sha256Hex(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) digest.update(buf, 0, n);
        }
        return hex(digest.digest());
    }

    public static File acceptRange(
            File directory,
            String name,
            long size,
            long offset,
            byte[] data,
            String sha256) throws Exception {
        if (directory == null) throw new IOException("assembly directory missing");
        if (size < 0 || offset < 0 || data == null || offset + data.length > size) {
            throw new IOException("invalid range");
        }
        if (sha256 == null || sha256.length() != 64) {
            throw new IOException("whole-file hash required");
        }
        return acceptRange(directory, name, size, offset, data.length, sha256, out -> out.write(data));
    }

    public interface RangeWriter {
        void write(java.io.OutputStream out) throws Exception;
    }

    public static File acceptRange(
            File directory,
            String name,
            long size,
            long offset,
            long length,
            String sha256,
            RangeWriter writer) throws Exception {
        if (directory == null) throw new IOException("assembly directory missing");
        if (size < 0 || offset < 0 || length < 0 || offset + length > size) {
            throw new IOException("invalid range");
        }
        if (sha256 == null || sha256.length() != 64) {
            throw new IOException("whole-file hash required");
        }
        if (!directory.exists() && !directory.mkdirs() && !directory.isDirectory()) {
            throw new IOException("cannot create assembly directory");
        }
        String safe = sanitize(name);
        File lockFile = new File(directory, safe + ".lock");
        acquireLock(lockFile);
        try {
            File part = new File(directory, safe + ".part");
            File ranges = new File(directory, safe + ".ranges");
            File dest = new File(directory, safe);
            try (RandomAccessFile raf = new RandomAccessFile(part, "rw")) {
                raf.setLength(size);
                raf.seek(offset);
                writer.write(new java.io.OutputStream() {
                    @Override public void write(int b) throws IOException {
                        raf.write(b);
                    }
                    @Override public void write(byte[] b, int off, int len) throws IOException {
                        raf.write(b, off, len);
                    }
                });
            }
            List<long[]> covered = readRanges(ranges);
            covered.add(new long[] {offset, length});
            covered = merge(covered);
            writeRanges(ranges, size, sha256, covered);
            if (!complete(covered, size)) {
                return null;
            }
            String actual = sha256Hex(part);
            if (!sha256.equalsIgnoreCase(actual)) {
                throw new IOException("assembled file hash mismatch");
            }
            Files.move(part.toPath(), dest.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            //noinspection ResultOfMethodCallIgnored
            ranges.delete();
            return dest;
        } finally {
            //noinspection ResultOfMethodCallIgnored
            lockFile.delete();
        }
    }

    private static void acquireLock(File lockFile) throws Exception {
        for (int i = 0; i < 200; i++) {
            if (lockFile.createNewFile()) return;
            Thread.sleep(10);
        }
        throw new IOException("assembly lock timeout");
    }

    static boolean complete(List<long[]> ranges, long size) {
        if (size == 0) return true;
        long cursor = 0;
        for (long[] range : ranges) {
            if (range[0] > cursor) return false;
            cursor = Math.max(cursor, range[0] + range[1]);
            if (cursor >= size) return true;
        }
        return cursor >= size;
    }

    private static List<long[]> readRanges(File file) throws IOException {
        if (!file.isFile()) return new ArrayList<>();
        List<long[]> out = new ArrayList<>();
        for (String line : Files.readAllLines(file.toPath(), StandardCharsets.US_ASCII)) {
            String[] parts = line.trim().split(" ");
            if (parts.length == 2 && Character.isDigit(parts[0].charAt(0))) {
                out.add(new long[] {Long.parseLong(parts[0]), Long.parseLong(parts[1])});
            }
        }
        return out;
    }

    private static void writeRanges(File file, long size, String sha256, List<long[]> ranges)
            throws IOException {
        StringBuilder out = new StringBuilder();
        out.append("size ").append(size).append('\n');
        out.append("sha256 ").append(sha256).append('\n');
        for (long[] range : ranges) {
            out.append(range[0]).append(' ').append(range[1]).append('\n');
        }
        Files.write(file.toPath(), out.toString().getBytes(StandardCharsets.US_ASCII));
    }

    private static List<long[]> merge(List<long[]> ranges) {
        if (ranges.isEmpty()) return ranges;
        ranges.sort((a, b) -> Long.compare(a[0], b[0]));
        List<long[]> out = new ArrayList<>();
        long[] current = ranges.get(0).clone();
        for (int i = 1; i < ranges.size(); i++) {
            long[] next = ranges.get(i);
            if (next[0] <= current[0] + current[1]) {
                long end = Math.max(current[0] + current[1], next[0] + next[1]);
                current[1] = end - current[0];
            } else {
                out.add(current);
                current = next.clone();
            }
        }
        out.add(current);
        return out;
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(String.format("%02x", b));
        return out.toString();
    }
}
