// The source of `sample-d8.dex`, the patch tests' realistic DEX. Rebuild it
// (from the repository root) with:
//
//   javac --release 11 -g -d <out> crates/aemu-core/src/patch/fixtures/Sample.java
//   d8 --debug --min-api 24 --output <out> <out>/com/example/Sample.class
//   cp <out>/classes.dex crates/aemu-core/src/patch/fixtures/sample-d8.dex
//
// The fixture was made with javac 26 and D8 9.3.16. Debug mode keeps the
// local-variable entries, which the round-trip test checks.
package com.example;

import java.util.ArrayList;
import java.util.List;

public class Sample {
    private static final int[] TABLE = {3, 1, 4, 1, 5, 9, 2, 6};
    private final List<String> names = new ArrayList<>();
    private long total;
    protected String label = "sample";

    public Sample(String first) {
        names.add(first);
    }

    public int pick(int kind) {
        int result;
        switch (kind) {
            case 0: result = 10; break;
            case 1: result = 20; break;
            case 2: result = 30; break;
            case 3: result = 40; break;
            default: result = -1;
        }
        return result;
    }

    public String sparse(int code) {
        switch (code) {
            case 7: return "seven";
            case 100: return "hundred";
            case 5000: return "many";
            default: return "other";
        }
    }

    public int parse(String text) {
        int value = 0;
        try {
            value = Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            value = -2;
        } finally {
            total += value;
        }
        return value;
    }

    public long sum() {
        long acc = 0;
        for (int i = 0; i < TABLE.length; i++) {
            int v = TABLE[i];
            if (v % 2 == 0) {
                continue;
            }
            acc += v * (long) i;
        }
        for (String n : names) {
            acc += n.length();
        }
        return acc + total;
    }

    public synchronized String describe(Object other, double ratio, char tag) {
        StringBuilder sb = new StringBuilder(label);
        sb.append(':').append(tag).append(ratio > 0.5 ? "high" : "low");
        if (other instanceof Sample) {
            Sample s = (Sample) other;
            sb.append(s.names.size());
        }
        return sb.toString();
    }

    public static boolean check(byte[] data) {
        if (data == null || data.length < 4) {
            return false;
        }
        int x = data[0] ^ data[1];
        x |= data[2] << 8;
        return x != (data[3] & 0xff);
    }

    public long[] fill() {
        return new long[] {1L, 2L, 3L, 4L};
    }
}
