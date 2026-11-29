#!/bin/bash
# Tests for parse_vpn_remotes (requires neither root nor network).
# Usage: CODE=/path/to/repo bash parse_tests.sh
#        PATH=/path/to/shim-busybox:$PATH CODE=... bash parse_tests.sh   # to test with the BusyBox awk (Alpine image)
#   shim: printf '#!/bin/sh\nexec /usr/bin/busybox awk "$@"\n' > shim/awk && chmod +x shim/awk
CODE=${CODE:?set CODE=/path/to/repo}
source "$CODE/lib/common.sh" 2>/dev/null
ok=0; ko=0
t() { printf '%b' "$2" > /tmp/p.conf; got=$(parse_vpn_remotes /tmp/p.conf | tr '\n' ';'); if [ "$got" = "$3" ]; then ok=$((ok+1)); printf '   OK %s\n' "$1"; else ko=$((ko+1)); printf '   KO %s\n        got: %s\n        expected: %s\n' "$1" "$got" "$3"; fi; }
echo "### v4 cases (non-regression)"
t "CRLF" 'proto udp\r\nremote 203.0.113.7 1194\r\n' '203.0.113.7 1194 udp;'
t "port directive + remote without port" 'proto udp\nport 1195\nremote h\n' 'h 1195 udp;'
t "proto tcp + port 443 + remote without port" 'proto tcp\nport 443\nremote h\n' 'h 443 tcp;'
t "remote BEFORE proto tcp" 'remote h 443\nproto tcp\n' 'h 443 tcp;'
t "remote BEFORE port and proto" 'remote h\nport 443\nproto tcp\n' 'h 443 tcp;'
t "explicit remote tcp4" 'remote h 443 tcp4\n' 'h 443 tcp;'
echo "### <connection> blocks"
t "2 blocks, own port/proto (review case)" 'client\n<connection>\nremote a\nport 1194\nproto udp\n</connection>\n<connection>\nremote b\nport 443\nproto tcp\n</connection>\n' 'a 1194 udp;b 443 tcp;'
t "block: port/proto BEFORE remote" '<connection>\nport 443\nproto tcp\nremote a\n</connection>\n' 'a 443 tcp;'
t "block: explicit remote 'remote a 8443 tcp'" '<connection>\nremote a 8443 tcp\n</connection>\n' 'a 8443 tcp;'
t "2 remotes in one block" '<connection>\nremote a\nremote b\nport 443\nproto tcp\n</connection>\n' 'a 443 tcp;b 443 tcp;'
t "mix: global remote + block" 'proto udp\nremote g 1194\n<connection>\nremote b\nport 443\nproto tcp\n</connection>\n' 'g 1194 udp;b 443 tcp;'
t "CRLF + blocks" '<connection>\r\nremote a\r\nport 443\r\nproto tcp\r\n</connection>\r\n' 'a 443 tcp;'
echo "### INHERITANCE of global options by the blocks (OpenVPN semantics)"
t "global proto tcp, block: 'remote a 443' (without proto)" 'proto tcp\n<connection>\nremote a 443\n</connection>\n' 'a 443 tcp;'
t "global proto tcp + port 443, block: 'remote a'" 'proto tcp\nport 443\n<connection>\nremote a\n</connection>\n' 'a 443 tcp;'
t "global proto tcp, block defines only the port" 'proto tcp\n<connection>\nremote a\nport 8443\n</connection>\n' 'a 8443 tcp;'
t "global after the blocks" '<connection>\nremote a\n</connection>\nproto tcp\nport 443\n' 'a 443 tcp;'
echo "### additional probes"
t "block redefines only proto (global port 443)" 'port 443\n<connection>\nremote a\nproto udp\n</connection>\n' 'a 443 udp;'
t "1st block without options, 2nd with" 'proto tcp\nport 443\n<connection>\nremote a\n</connection>\n<connection>\nremote b\nport 1194\nproto udp\n</connection>\n' 'a 443 tcp;b 1194 udp;'
t "indentation/tabs in a block" '<connection>\n\tremote a\n\t  port 443\n\tproto tcp\n</connection>\n' 'a 443 tcp;'
t "commented lines # and ;" '# remote x 1\n; remote y 2\nremote a 1194 udp\n' 'a 1194 udp;'
t "remote-random / remote-cert-tls ignored" 'remote-random\nremote-cert-tls server\nremote a 1194 udp\n' 'a 1194 udp;'
t "proto udp6 / tcp6-client normalized" 'proto udp6\nremote a 1194\nremote b 443 tcp6-client\n' 'a 1194 udp;b 443 tcp;'
t "literal IPv6 remote" 'proto udp\nremote 2001:db8::1 1194\n' '2001:db8::1 1194 udp;'
t "rport directive (equals the remote port)" 'proto tcp\nrport 443\nremote a\n' 'a 443 tcp;'
t "rport in a block" '<connection>\nremote a\nrport 443\nproto tcp\n</connection>\n' 'a 443 tcp;'
t "UTF-8 BOM on the 1st line (proto)" '\xef\xbb\xbfproto tcp\nremote a 443\n' 'a 443 tcp;'
t "empty file / no remote" 'client\ndev tun\n' ''
t "unknown proto ignored (remote dropped)" 'proto foo\nremote a 1194\n' ''
echo "### rport/BOM cases (reported in the log)"
t "global rport alone" 'proto tcp\nrport 443\nremote a\n' 'a 443 tcp;'
t "rport wins over port" 'proto tcp\nport 1194\nrport 443\nremote a\n' 'a 443 tcp;'
t "explicit port on the remote line wins over rport" 'proto tcp\nrport 443\nremote a 8443\n' 'a 8443 tcp;'
t "global rport inherited by a block" 'proto tcp\nrport 443\n<connection>\nremote a\n</connection>\n' 'a 443 tcp;'
t "BOM + proto on the 1st line" '\xef\xbb\xbfproto tcp\nremote a 443\n' 'a 443 tcp;'
t "BOM + <connection> block on the 1st line" '\xef\xbb\xbf<connection>\nremote a\nport 443\nproto tcp\n</connection>\n' 'a 443 tcp;'
t "BOM + CRLF + remote on the 1st line" '\xef\xbb\xbfremote a 443 tcp\r\nproto tcp\r\n' 'a 443 tcp;'
echo "### scope crossings"
t "global rport + 2 blocks (only one redefines port)" 'proto tcp\nrport 443\n<connection>\nremote a\n</connection>\n<connection>\nremote b\nrport 8443\n</connection>\n' 'a 443 tcp;b 8443 tcp;'
t "block port VS global rport (the block scope should win)" 'proto tcp\nrport 443\n<connection>\nremote a\nport 8443\n</connection>\n' 'a 8443 tcp;'
t "lport ignored (local port, no effect on the remote)" 'proto udp\nlport 5000\nremote a 1194\n' 'a 1194 udp;'
t "BOM alone on a comment line" '\xef\xbb\xbf# comment\nremote a 443 tcp\n' 'a 443 tcp;'
echo "   -> $ok passed / $ko failed"
[ "$ko" -eq 0 ]
