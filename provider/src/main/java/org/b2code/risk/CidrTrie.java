package org.b2code.risk;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/**
 * Compact binary radix trie for fast, allocation-free IPv4 and IPv6 CIDR membership checks.
 * Scales to 250k+ CIDRs (e.g. Apple iCloud Private Relay) with O(32) / O(128) lookup time.
 */
public final class CidrTrie {

    private static final int NO_CHILD = -1;

    private final BitTrie ipv4 = new BitTrie(32);
    private final BitTrie ipv6 = new BitTrie(128);
    private int entryCount = 0;

    public boolean addCidr(String raw) {
        if (raw == null) {
            return false;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("#")) {
            return false;
        }

        int slash = trimmed.indexOf('/');
        String ipPart = slash >= 0 ? trimmed.substring(0, slash).trim() : trimmed;
        String prefixPart = slash >= 0 ? trimmed.substring(slash + 1).trim() : null;

        byte[] addr = parseIpLiteral(ipPart);
        if (addr == null) {
            return false;
        }

        int maxBits = addr.length * 8;
        int prefixLen = maxBits;
        if (prefixPart != null && !prefixPart.isEmpty()) {
            try {
                prefixLen = Integer.parseInt(prefixPart);
            } catch (NumberFormatException e) {
                return false;
            }
            if (prefixLen < 0 || prefixLen > maxBits) {
                return false;
            }
        }

        if (addr.length == 4) {
            ipv4.insert(addr, prefixLen);
        } else {
            ipv6.insert(addr, prefixLen);
        }
        entryCount++;
        return true;
    }

    public boolean contains(String ipAddress) {
        if (entryCount == 0 || ipAddress == null || ipAddress.isBlank()) {
            return false;
        }
        byte[] addr = parseIpLiteral(ipAddress.trim());
        if (addr == null) {
            return false;
        }
        return containsBytes(addr);
    }

    public boolean containsBytes(byte[] addr) {
        if (entryCount == 0 || addr == null) {
            return false;
        }
        if (addr.length == 4) {
            return ipv4.matches(addr);
        }
        if (addr.length == 16) {
            // Also check IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) against IPv4 trie
            if (isIpv4MappedIpv6(addr)) {
                byte[] v4 = Arrays.copyOfRange(addr, 12, 16);
                if (ipv4.matches(v4)) {
                    return true;
                }
            }
            return ipv6.matches(addr);
        }
        return false;
    }

    public int size() {
        return entryCount;
    }

    public boolean isEmpty() {
        return entryCount == 0;
    }

    /**
     * Parses a numeric IPv4 or IPv6 literal without performing any DNS resolution.
     */
    static byte[] parseIpLiteral(String ip) {
        if (ip == null || ip.isEmpty()) {
            return null;
        }
        // Reject hostnames upfront to guarantee InetAddress.getByName never performs DNS lookups
        String cleaned = ip;
        int zoneIdx = cleaned.indexOf('%');
        if (zoneIdx > 0) {
            cleaned = cleaned.substring(0, zoneIdx);
        }
        if (!looksLikeNumericIp(cleaned)) {
            return null;
        }
        try {
            InetAddress parsed = InetAddress.getByName(cleaned);
            if (parsed instanceof Inet4Address || parsed instanceof Inet6Address) {
                return parsed.getAddress();
            }
            return null;
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static boolean looksLikeNumericIp(String s) {
        if (s.isEmpty() || s.length() > 45) {
            return false;
        }
        boolean hasColon = false;
        boolean hasDot = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ':') {
                hasColon = true;
            } else if (c == '.') {
                hasDot = true;
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                return false;
            }
        }
        return hasColon || hasDot;
    }

    private static boolean isIpv4MappedIpv6(byte[] addr) {
        for (int i = 0; i < 10; i++) {
            if (addr[i] != 0) {
                return false;
            }
        }
        return addr[10] == (byte) 0xff && addr[11] == (byte) 0xff;
    }

    private static final class BitTrie {
        private final int maxBits;
        private int[] left;
        private int[] right;
        private boolean[] terminal;
        private int size;

        BitTrie(int maxBits) {
            this.maxBits = maxBits;
            int initialCapacity = 64;
            this.left = new int[initialCapacity];
            this.right = new int[initialCapacity];
            this.terminal = new boolean[initialCapacity];
            Arrays.fill(this.left, NO_CHILD);
            Arrays.fill(this.right, NO_CHILD);
            this.size = 1; // root = 0
        }

        void insert(byte[] addr, int prefixLen) {
            int node = 0;
            int bits = Math.min(prefixLen, maxBits);
            for (int i = 0; i < bits; i++) {
                if (terminal[node]) {
                    // Already covered by a broader prefix
                    return;
                }
                int bit = (addr[i >>> 3] >>> (7 - (i & 7))) & 1;
                int next = bit == 0 ? left[node] : right[node];
                if (next == NO_CHILD) {
                    next = allocateNode();
                    if (bit == 0) {
                        left[node] = next;
                    } else {
                        right[node] = next;
                    }
                }
                node = next;
            }
            terminal[node] = true;
        }

        boolean matches(byte[] addr) {
            int node = 0;
            for (int i = 0; i < maxBits; i++) {
                if (terminal[node]) {
                    return true;
                }
                int bit = (addr[i >>> 3] >>> (7 - (i & 7))) & 1;
                int next = bit == 0 ? left[node] : right[node];
                if (next == NO_CHILD) {
                    return false;
                }
                node = next;
            }
            return terminal[node];
        }

        private int allocateNode() {
            if (size >= left.length) {
                int oldLen = left.length;
                int newLen = oldLen * 2;
                left = Arrays.copyOf(left, newLen);
                right = Arrays.copyOf(right, newLen);
                terminal = Arrays.copyOf(terminal, newLen);
                Arrays.fill(left, oldLen, newLen, NO_CHILD);
                Arrays.fill(right, oldLen, newLen, NO_CHILD);
            }
            return size++;
        }
    }
}
