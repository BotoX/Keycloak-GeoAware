package org.b2code.risk;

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
        return addCidr(raw, 0, 0);
    }

    /**
     * Adds a CIDR or single-IP entry, rejecting entries whose prefix length is broader than
     * {@code minIpv4Prefix} / {@code minIpv6Prefix} (defends against poisoned {@code /0} feeds).
     */
    public boolean addCidr(String raw, int minIpv4Prefix, int minIpv6Prefix) {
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
        int minBits = addr.length == 4 ? Math.max(0, minIpv4Prefix) : Math.max(0, minIpv6Prefix);
        int prefixLen = maxBits;
        if (prefixPart != null && !prefixPart.isEmpty()) {
            try {
                prefixLen = Integer.parseInt(prefixPart);
            } catch (NumberFormatException e) {
                return false;
            }
            if (prefixLen < minBits || prefixLen > maxBits) {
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
     * Converts a numeric IPv4 or IPv6 literal into an {@link InetAddress} without ever performing DNS resolution.
     */
    public static InetAddress toInetAddress(String ip) {
        byte[] bytes = parseIpLiteral(ip);
        if (bytes == null) {
            return null;
        }
        try {
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    /**
     * Returns true for non-global IPv4/IPv6 addresses (RFC1918, loopback, link-local,
     * CGNAT 100.64.0.0/10, IPv6 ULA fc00::/7, multicast, unspecified, and IPv4-mapped equivalents).
     */
    public static boolean isLocalOrPrivate(byte[] addr) {
        if (addr == null) {
            return false;
        }
        if (addr.length == 4) {
            int b0 = addr[0] & 0xFF;
            int b1 = addr[1] & 0xFF;
            if (b0 == 0 || b0 == 10 || b0 == 127) {
                return true;
            }
            if (b0 == 100 && (b1 & 0xC0) == 64) { // 100.64.0.0/10 CGNAT
                return true;
            }
            if (b0 == 169 && b1 == 254) { // 169.254.0.0/16 link-local
                return true;
            }
            if (b0 == 172 && (b1 & 0xF0) == 16) { // 172.16.0.0/12
                return true;
            }
            if (b0 == 192 && b1 == 168) { // 192.168.0.0/16
                return true;
            }
            return b0 >= 224; // multicast & reserved/broadcast
        }
        if (addr.length == 16) {
            if (isIpv4MappedIpv6(addr)) {
                return isLocalOrPrivate(Arrays.copyOfRange(addr, 12, 16));
            }
            boolean allZero = true;
            for (int i = 0; i < 15; i++) {
                if (addr[i] != 0) {
                    allZero = false;
                    break;
                }
            }
            if (allZero && (addr[15] == 0 || addr[15] == 1)) { // :: and ::1
                return true;
            }
            int b0 = addr[0] & 0xFF;
            int b1 = addr[1] & 0xFF;
            if ((b0 & 0xFE) == 0xFC) { // fc00::/7 ULA
                return true;
            }
            if (b0 == 0xFE && ((b1 & 0xC0) == 0x80 || (b1 & 0xC0) == 0xC0)) { // fe80::/10, fec0::/10
                return true;
            }
            return b0 == 0xFF; // ff00::/8 multicast
        }
        return false;
    }

    /**
     * Strictly parses a numeric IPv4 or IPv6 literal into raw bytes without ever performing DNS resolution.
     */
    public static byte[] parseIpLiteral(String ip) {
        if (ip == null) {
            return null;
        }
        String cleaned = ip.trim();
        if (cleaned.isEmpty() || cleaned.length() > 64) {
            return null;
        }
        // Handle bracketed IPv6 literals like [2001:db8::1]
        if (cleaned.startsWith("[") && cleaned.endsWith("]") && cleaned.length() > 2) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }
        int zoneIdx = cleaned.indexOf('%');
        if (zoneIdx >= 0) {
            cleaned = cleaned.substring(0, zoneIdx);
            if (cleaned.indexOf(':') < 0) {
                return null; // Zone IDs are only valid on IPv6 literals
            }
        }
        if (cleaned.indexOf(':') >= 0) {
            return parseIpv6Literal(cleaned);
        }
        return parseIpv4Literal(cleaned);
    }

    private static byte[] parseIpv4Literal(String s) {
        int len = s.length();
        if (len < 7 || len > 15) {
            return null;
        }
        byte[] out = new byte[4];
        int octet = 0;
        int val = 0;
        int digits = 0;
        boolean leadingZero = false;

        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c == '.') {
                if (digits == 0 || octet >= 3) {
                    return null;
                }
                out[octet++] = (byte) val;
                val = 0;
                digits = 0;
                leadingZero = false;
            } else if (c >= '0' && c <= '9') {
                if (digits == 0 && c == '0') {
                    leadingZero = true;
                } else if (leadingZero) {
                    return null; // Reject ambiguous octal-style leading zeros
                }
                val = val * 10 + (c - '0');
                digits++;
                if (digits > 3 || val > 255) {
                    return null;
                }
            } else {
                return null;
            }
        }
        if (digits == 0 || octet != 3) {
            return null;
        }
        out[3] = (byte) val;
        return out;
    }

    private static byte[] parseIpv6Literal(String s) {
        int len = s.length();
        if (len < 2 || len > 45) {
            return null;
        }

        // Check for optional embedded IPv4 suffix (e.g. ::ffff:192.0.2.1)
        byte[] ipv4Tail = null;
        int dotIdx = s.indexOf('.');
        String v6Part = s;
        if (dotIdx >= 0) {
            int lastColon = s.lastIndexOf(':');
            if (lastColon < 0 || lastColon > dotIdx) {
                return null;
            }
            ipv4Tail = parseIpv4Literal(s.substring(lastColon + 1));
            if (ipv4Tail == null) {
                return null;
            }
            // Keep "::" intact if the IPv4 tail directly follows "::"
            if (lastColon > 0 && s.charAt(lastColon - 1) == ':') {
                v6Part = s.substring(0, lastColon + 1);
            } else {
                v6Part = s.substring(0, lastColon);
            }
        }

        int targetGroups = ipv4Tail != null ? 6 : 8;
        int doubleColon = v6Part.indexOf("::");
        if (doubleColon >= 0 && v6Part.indexOf("::", doubleColon + 2) >= 0) {
            return null; // More than one "::"
        }

        int[] headGroups;
        int[] tailGroups;
        if (doubleColon >= 0) {
            String left = v6Part.substring(0, doubleColon);
            String right = v6Part.substring(doubleColon + 2);
            if (left.startsWith(":") || right.endsWith(":")) {
                return null;
            }
            headGroups = left.isEmpty() ? new int[0] : parseHexGroups(left);
            tailGroups = right.isEmpty() ? new int[0] : parseHexGroups(right);
            if (headGroups == null || tailGroups == null) {
                return null;
            }
            if (headGroups.length + tailGroups.length >= targetGroups) {
                return null; // "::" must compress at least one 16-bit group
            }
        } else {
            headGroups = parseHexGroups(v6Part);
            if (headGroups == null || headGroups.length != targetGroups) {
                return null;
            }
            tailGroups = new int[0];
        }

        byte[] out = new byte[16];
        int pos = 0;
        for (int g : headGroups) {
            out[pos++] = (byte) (g >>> 8);
            out[pos++] = (byte) (g & 0xFF);
        }
        int zeroGroups = targetGroups - headGroups.length - tailGroups.length;
        pos += zeroGroups * 2;
        for (int g : tailGroups) {
            out[pos++] = (byte) (g >>> 8);
            out[pos++] = (byte) (g & 0xFF);
        }
        if (ipv4Tail != null) {
            System.arraycopy(ipv4Tail, 0, out, 12, 4);
        }
        return out;
    }

    private static int[] parseHexGroups(String segment) {
        if (segment.isEmpty() || segment.startsWith(":") || segment.endsWith(":")) {
            return null;
        }
        String[] parts = segment.split(":", -1);
        if (parts.length > 8) {
            return null;
        }
        int[] groups = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 4) {
                return null;
            }
            int val = 0;
            for (int j = 0; j < p.length(); j++) {
                int digit = Character.digit(p.charAt(j), 16);
                if (digit < 0) {
                    return null;
                }
                val = (val << 4) | digit;
            }
            groups[i] = val;
        }
        return groups;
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
