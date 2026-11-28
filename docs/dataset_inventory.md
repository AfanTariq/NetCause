# Dataset inventory: data\fox
Files: 13217   Total size: 9.5 GB

## Most common extensions
- (none): 3167
- .py: 1895
- .yml: 1465
- .ini: 1152
- .conf: 931
- .rules: 677
- .service: 524
- .load: 415
- .log: 310
- .php: 213

## Metadata files found
- gather/attacker_0/logs/attacks.log

## labels: 8 files, 92.2 MB
- labels/intranet_server/logs/apache2/intranet.price.fox.org-access.log.2 (83.1 MB)
      {"line": 886, "labels": ["service_scan", "foothold"], "rules": {"service_scan": ["attacker.service_scan"], "foothold": ["attacker.service_scan"]}}
      {"line": 887, "labels": ["service_scan", "foothold"], "rules": {"service_scan": ["attacker.service_scan"], "foothold": ["attacker.service_scan"]}}
- labels/inet-firewall/logs/dnsmasq.log (8.8 MB)
      {"line": 1, "labels": ["dnsteal", "attacker", "dnsteal-received"], "rules": {"dnsteal": ["dnsteal.domain.match"], "attacker": ["dnsteal.domain.match"], "dnsteal-received": ["dnstea
      {"line": 2, "labels": ["dnsteal", "attacker", "dnsteal-received"], "rules": {"dnsteal": ["dnsteal.domain.match"], "attacker": ["dnsteal.domain.match"], "dnsteal-received": ["dnstea
- labels/intranet_server/logs/apache2/intranet.price.fox.org-error.log.1 (375.2 KB)
      {"line": 3, "labels": ["attacker_http", "foothold", "wpscan"], "rules": {"attacker_http": ["attacker.foothold.apache.error_substring"], "foothold": ["attacker.foothold.apache.error
      {"line": 4, "labels": ["attacker_http", "foothold", "wpscan"], "rules": {"attacker_http": ["attacker.foothold.apache.error", "attacker.foothold.apache.access_error"], "foothold": [
- labels/monitoring/logs/logstash/intranet-server/2022-01-18-system.cpu.log (7.3 KB)
      {"line": 1013, "labels": ["escalate", "crack_passwords"], "rules": {"escalate": ["attacker.escalate.wpcrack"], "crack_passwords": ["attacker.escalate.wpcrack"]}}
      {"line": 1014, "labels": ["escalate", "crack_passwords"], "rules": {"escalate": ["attacker.escalate.wpcrack"], "crack_passwords": ["attacker.escalate.wpcrack"]}}
- labels/intranet_server/logs/audit/audit.log (5.0 KB)
      {"line": 2079, "labels": ["attacker_change_user", "escalate"], "rules": {"attacker_change_user": ["attacker.escalate.audit.su.login", "attacker.escalate.audit.systemd.session"], "e
      {"line": 2080, "labels": ["attacker_change_user", "escalate"], "rules": {"attacker_change_user": ["attacker.escalate.audit.su.login"], "escalate": ["attacker.escalate.audit.su.logi
- labels/vpn/logs/openvpn.log (4.2 KB)
      {"line": 5014, "labels": ["attacker_vpn", "foothold"], "rules": {"attacker_vpn": ["attacker.foothold.vpn.ip"], "foothold": ["attacker.foothold.vpn.ip"]}}
      {"line": 5015, "labels": ["attacker_vpn", "foothold"], "rules": {"attacker_vpn": ["attacker.foothold.vpn.ip"], "foothold": ["attacker.foothold.vpn.ip"]}}

## apache: 1142 files, 131.3 MB
- gather/intranet_server/logs/apache2/intranet.price.fox.org-access.log.2 (64.1 MB)
      172.17.130.196 - - [18/Jan/2022:08:02:04 +0000] "GET / HTTP/1.1" 200 6128 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/95.0.4638.69 Sa
      172.17.130.196 - - [18/Jan/2022:08:02:05 +0000] "GET /wp-includes/css/dist/block-library/style.min.css?ver=5.8.3 HTTP/1.1" 200 10846 "http://intranet.price.fox.org/" "Mozilla/5.0 (
- gather/mail/logs/horde/horde-access.log (15.0 MB)
      172.17.130.37 - - [15/Jan/2022:06:26:52 +0000] "GET / HTTP/1.1" 302 3143 "-" "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox/86.0"
      172.17.130.37 - - [15/Jan/2022:06:26:52 +0000] "GET /login.php HTTP/1.1" 200 2457 "-" "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0) Gecko/20100101 Firefox/86.0"
- gather/taylorcruz_mail/logs/horde/horde-access.log (6.5 MB)
      192.168.129.209 - - [14/Jan/2022:12:15:02 +0000] "GET / HTTP/1.1" 302 3229 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/95.0.4638.69 S
      192.168.129.209 - - [14/Jan/2022:12:15:02 +0000] "GET /login.php HTTP/1.1" 200 2465 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/95.0.
- gather/webserver/logs/apache2/mail.price.fox.org-access.log.1 (3.6 MB)
      172.17.130.196 - - [19/Jan/2022:06:25:06 +0000] "GET /imp/themes/default/graphics/forward.png HTTP/1.1" 200 3515 "https://mail.price.fox.org/imp/themes/default/dynamic/screen.css" 
      172.17.130.196 - - [19/Jan/2022:06:25:06 +0000] "GET /imp/themes/default/graphics/flags/deleted-inv.png HTTP/1.1" 200 3438 "https://mail.price.fox.org/imp/themes/default/dynamic/sc
- gather/webserver/logs/apache2/mail.price.fox.org-access.log.3 (3.4 MB)
      172.17.130.196 - - [17/Jan/2022:06:25:14 +0000] "GET /turba/add.php HTTP/1.1" 200 22215 "https://mail.price.fox.org/turba/contact.php?source=Vf1_MuNC7ROuN3bIwWk33BH&key=h_y6s5RExxQ
      172.17.130.196 - - [17/Jan/2022:06:25:24 +0000] "POST /turba/add.php HTTP/1.1" 302 1093 "https://mail.price.fox.org/turba/add.php" "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:86.0)
- gather/whittaker_mail/logs/horde/horde-access.log (2.9 MB)
      192.168.131.165 - - [14/Jan/2022:11:41:29 +0000] "GET / HTTP/1.1" 302 3223 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/95.0.4638.69 S
      192.168.131.165 - - [14/Jan/2022:11:41:29 +0000] "GET /login.php HTTP/1.1" 200 2463 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/95.0.

## auth: 204 files, 3.8 MB
- gather/monitoring/logs/logstash/internal-share/2022-01-14-system.auth.log (826.2 KB)
      {"message":"Jan 14 08:00:56 internal-share useradd[897]: new group: name=ait, GID=1001","@timestamp":"2022-01-14T11:15:32.776Z","log":{"file":{"path":"/var/log/auth.log"},"offset":
      {"message":"Jan 14 08:00:56 internal-share useradd[897]: add 'ait' to group 'netdev'","@timestamp":"2022-01-14T11:15:32.777Z","log":{"file":{"path":"/var/log/auth.log"},"offset":15
- gather/monitoring/logs/logstash/intranet-server/2022-01-14-system.auth.log (636.5 KB)
      {"message":"Jan 14 07:59:44 intranet-server useradd[849]: add 'ait' to group 'audio'","@timestamp":"2022-01-14T11:15:32.816Z","log":{"file":{"path":"/var/log/auth.log"},"offset":55
      {"message":"Jan 14 07:59:44 intranet-server useradd[849]: add 'ait' to shadow group 'dip'","@timestamp":"2022-01-14T11:15:32.817Z","log":{"file":{"path":"/var/log/auth.log"},"offse
- gather/cloud_share/logs/auth.log (126.4 KB)
      Jan 16 06:25:52 cloud-share CRON[29514]: pam_unix(cron:session): session closed for user root
      Jan 16 06:30:01 cloud-share CRON[29689]: pam_unix(cron:session): session opened for user www-data by (uid=0)
- gather/monitoring/logs/logstash/intranet-server/2022-01-15-system.auth.log (114.9 KB)
      {"message":"Jan 15 00:09:02 intranet-server CRON[9852]: pam_unix(cron:session): session opened for user root by (uid=0)","@timestamp":"2022-01-15T00:09:09.183Z","service":{"type":"
      {"message":"Jan 15 00:09:02 intranet-server CRON[9852]: pam_unix(cron:session): session closed for user root","@timestamp":"2022-01-15T00:09:09.183Z","service":{"type":"system"},"l
- gather/monitoring/logs/logstash/intranet-server/2022-01-18-system.auth.log (107.4 KB)
      {"message":"Jan 18 00:09:01 intranet-server CRON[26337]: pam_unix(cron:session): session opened for user root by (uid=0)","@timestamp":"2022-01-18T00:09:06.157Z","service":{"type":
      {"message":"Jan 18 00:09:01 intranet-server CRON[26337]: pam_unix(cron:session): session closed for user root","@timestamp":"2022-01-18T00:09:06.157Z","service":{"type":"system"},"
- gather/monitoring/logs/logstash/intranet-server/2022-01-17-system.auth.log (102.7 KB)
      {"message":"Jan 17 00:09:01 intranet-server CRON[21305]: pam_unix(cron:session): session opened for user root by (uid=0)","@timestamp":"2022-01-17T00:09:09.743Z","log":{"file":{"pa
      {"message":"Jan 17 00:09:01 intranet-server CRON[21305]: pam_unix(cron:session): session closed for user root","@timestamp":"2022-01-17T00:09:09.743Z","service":{"type":"system"},"

## dns: 559 files, 146.8 MB
- gather/attacker_0/logs/dnsteal/traffic.json (59.0 MB)
      {"timestamp":"1642157167037","no_":"11","time":"8.405512","source":"192.168.255.254","destination":"192.168.130.77","protocol":"DNS","length":"291","info":"Standard query 0x0dfa A 
      {"timestamp":"1642157167037","no_":"12","time":"8.405976","source":"192.168.130.77","destination":"192.168.255.254","protocol":"DNS","length":"310","info":"Standard query response 
- gather/inet-dns/logs/dnsmasq.log (37.1 MB)
      Jan 14 08:16:58 dnsmasq[14460]: started, version 2.79 cachesize 150
      Jan 14 08:16:58 dnsmasq[14460]: compile time options: IPv6 GNU-getopt DBus i18n IDN DHCP DHCPv6 no-Lua TFTP conntrack ipset auth nettlehash DNSSEC loop-detect inotify
- gather/inet-firewall/logs/dnsmasq.log (27.5 MB)
      Jan 15 00:00:03 dnsmasq[14522]: query[A] 3x6-.546-.2PoxC1PkS*qtk0p2kKZGSYsWe2X*u678tHnPA6vJb6cp7itF6Qlb7/ZNOUZ*-.tO4afCcp4TpC6S0KJF27aqpRaGLcHzZCkPnUWPug2PpcImBWfcLFKlm5p5r3-.Ewvg4
      Jan 15 00:00:03 dnsmasq[14522]: forwarded 3x6-.546-.2PoxC1PkS*qtk0p2kKZGSYsWe2X*u678tHnPA6vJb6cp7itF6Qlb7/ZNOUZ*-.tO4afCcp4TpC6S0KJF27aqpRaGLcHzZCkPnUWPug2PpcImBWfcLFKlm5p5r3-.Ewvg
- gather/inet-dns/logs/journal/cd2115c18fea4f20b8681742d0e468b1/system.journal (8.0 MB)
      LPKSHHRH              \�'�M������H�!���O �hB��h��	4�C`Hk�>����M\�'�M������H�       �     �      �*            �      X,+     {%      q      M	             8G 
           8�
- gather/inet-dns/logs/journal/cd2115c18fea4f20b8681742d0e468b1/user-1000.journal (8.0 MB)
      LPKSHHRH               �+/�*I틹��.s��!���O �hB��h��	4�C`Hk�>����M �+/�*I틹��.s��       �     �      �*            �      �     u      �       K	      �      �V     
      �C�� �<�'x   �      #               �             �                                                                                                                            
- gather/attacker_0/logs/dnsteal.log (2.3 MB)
      {"endtime": 1642506960.0, "event": "DNS server listening", "ip": "192.168.130.77", "level": "info", "port": 53, "timestamp": 1642157163.7248886}
      {"event": "On the victim machine, use any of the following commands:", "level": "info", "timestamp": 1642157163.7256954}

## vpn: 496 files, 765.9 MB
- gather/vpn/logs/suricata/eve.json (418.5 MB)
      {"timestamp":"2022-01-14T11:20:40.823015+0000","event_type":"stats","stats":{"uptime":27,"capture":{"kernel_packets":0,"kernel_drops":0,"errors":0},"decoder":{"pkts":0,"bytes":0,"i
      {"timestamp":"2022-01-14T11:20:48.859712+0000","event_type":"stats","stats":{"uptime":35,"capture":{"kernel_packets":0,"kernel_drops":0,"errors":0},"decoder":{"pkts":0,"bytes":0,"i
- gather/vpn/logs/suricata/stats.log (312.4 MB)
      ------------------------------------------------------------------------------------
      Date: 1/14/2022 -- 11:20:40 (uptime: 0d, 00h 00m 27s)
- gather/vpn/logs/journal/7569911a516548b3b4a482a73a5ed8b1/system.journal (8.0 MB)
      LPKSHHRH              b���G�Oʛn�ք Bui�QeH�����:^ر�9PR%rE���j�(��b���G�Oʛn�ք B�       �     �      �*            �      p�B     �=            )             8G     �
           Xr                                      X-     ��8                     �$*     �$*                                                     @�      @�                             
- gather/vpn/logs/journal/7569911a516548b3b4a482a73a5ed8b1/user-1000.journal (8.0 MB)
      LPKSHHRH              �z�H�DQ� �7���ui�QeH�����:^ر�9PR%rE���j�(���z�H�DQ� �7����       �     �      �*            �      �W     b            "      �      �V    
           �I
- gather/vpn/configs/suricata/rules/emerging-malware.rules (4.5 MB)
      # Emerging Threats
      #
- gather/vpn/configs/suricata/rules/emerging-web_specific_apps.rules (3.6 MB)
      # Emerging Threats
      #

## firewall: 550 files, 806.2 MB
- gather/inet-firewall/logs/suricata/eve.json (454.6 MB)
      {"timestamp":"2022-01-14T11:20:47.787122+0000","flow_id":161110071116466,"in_iface":"ens3","event_type":"dns","src_ip":"192.168.128.4","src_port":62003,"dest_ip":"192.168.255.254",
      {"timestamp":"2022-01-14T11:20:47.791384+0000","flow_id":161110071116466,"in_iface":"ens3","event_type":"dns","src_ip":"192.168.128.4","src_port":62003,"dest_ip":"192.168.255.254",
- gather/inet-firewall/logs/suricata/stats.log (316.0 MB)
      ------------------------------------------------------------------------------------
      Date: 1/14/2022 -- 11:20:54 (uptime: 0d, 00h 00m 40s)
- gather/inet-firewall/logs/journal/43bb560aa08c4f0692c3e66626ac222e/system.journal (8.0 MB)
      LPKSHHRH              z�M�h�D$�k5{�MC�V
      ��O���f&�".��_�P�D:���v6w�z�M�h�D$�k5{�M�       �     �      �*            �       bJ     �G      �      �             8G     ����� -�?�� ���#x   !&      q        
- gather/inet-firewall/logs/journal/43bb560aa08c4f0692c3e66626ac222e/user-1000.journal (8.0 MB)
      LPKSHHRH              U�S��IN��j�9լqC�V
      ��O���f&�".��_�P�D:���v6w�U�S��IN��j�9լq�       �     �      �*            �      Ю     {      �       �      �      W     /��a�� �	�?�� K��#x   �      #         
- gather/inet-firewall/configs/suricata/rules/emerging-malware.rules (4.5 MB)
      # Emerging Threats
      #
- gather/inet-firewall/configs/suricata/rules/emerging-web_specific_apps.rules (3.6 MB)
      # Emerging Threats
      #

## suricata: 471 files, 3.1 GB
- gather/webserver/logs/suricata/eve.json (431.3 MB)
      {"timestamp":"2022-01-14T11:20:40.972249+0000","event_type":"stats","stats":{"uptime":27,"capture":{"kernel_packets":0,"kernel_drops":0,"errors":0},"decoder":{"pkts":0,"bytes":0,"i
      {"timestamp":"2022-01-14T11:20:48.973522+0000","event_type":"stats","stats":{"uptime":35,"capture":{"kernel_packets":0,"kernel_drops":0,"errors":0},"decoder":{"pkts":0,"bytes":0,"i
- gather/internal_share/logs/suricata/eve.json (374.0 MB)
      {"timestamp":"2022-01-14T11:20:56.792310+0000","event_type":"stats","stats":{"uptime":42,"capture":{"kernel_packets":4,"kernel_drops":0,"errors":0},"decoder":{"pkts":4,"bytes":168,
      {"timestamp":"2022-01-14T11:20:56.819689+0000","flow_id":939353850806761,"in_iface":"ens3","event_type":"dns","src_ip":"10.35.33.111","src_port":42855,"dest_ip":"10.35.32.1","dest_
- gather/cloud_share/logs/suricata/eve.json (357.9 MB)
      {"timestamp":"2022-01-14T11:20:57.273380+0000","event_type":"stats","stats":{"uptime":43,"capture":{"kernel_packets":0,"kernel_drops":0,"errors":0},"decoder":{"pkts":0,"bytes":0,"i
      {"timestamp":"2022-01-14T11:21:05.280115+0000","event_type":"stats","stats":{"uptime":51,"capture":{"kernel_packets":0,"kernel_drops":0,"errors":0},"decoder":{"pkts":0,"bytes":0,"i
- gather/intranet_server/logs/suricata/eve.json (348.2 MB)
      {"timestamp":"2022-01-14T11:20:59.361751+0000","event_type":"stats","stats":{"uptime":44,"capture":{"kernel_packets":20,"kernel_drops":0,"errors":0},"decoder":{"pkts":20,"bytes":12
      {"timestamp":"2022-01-14T11:21:07.362698+0000","event_type":"stats","stats":{"uptime":52,"capture":{"kernel_packets":25,"kernel_drops":0,"errors":0},"decoder":{"pkts":25,"bytes":13
- gather/intranet_server/logs/suricata/stats.log (287.4 MB)
      ------------------------------------------------------------------------------------
      Date: 1/14/2022 -- 11:20:59 (uptime: 0d, 00h 00m 44s)
- gather/cloud_share/logs/suricata/stats.log (286.6 MB)
      ------------------------------------------------------------------------------------
      Date: 1/14/2022 -- 11:20:57 (uptime: 0d, 00h 00m 43s)

## audit: 83 files, 5.5 MB
- gather/mail/logs/audit/audit.log (2.1 MB)
      type=USER_ACCT msg=audit(1642205341.446:1868): pid=7406 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="root" exe="/usr/sbin/cron" hostname=? addr=? terminal=cron
      type=CRED_ACQ msg=audit(1642205341.454:1869): pid=7406 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron" hostname=? addr=? terminal=cron res
- gather/cloud_share/logs/audit/audit.log (1008.3 KB)
      type=USER_ACCT msg=audit(1642204801.159:657): pid=5790 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="www-data" exe="/usr/sbin/cron" hostname=? addr=? terminal=c
      type=CRED_ACQ msg=audit(1642204801.163:658): pid=5790 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:setcred acct="www-data" exe="/usr/sbin/cron" hostname=? addr=? terminal=cron 
- gather/intranet_server/logs/audit/audit.log (511.7 KB)
      type=USER_ACCT msg=audit(1642205342.071:371): pid=9852 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="root" exe="/usr/sbin/cron" hostname=? addr=? terminal=cron 
      type=CRED_ACQ msg=audit(1642205342.071:372): pid=9852 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron" hostname=? addr=? terminal=cron res=
- gather/webserver/logs/audit/audit.log (498.2 KB)
      type=USER_ACCT msg=audit(1642205341.337:357): pid=4733 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting acct="root" exe="/usr/sbin/cron" hostname=? addr=? terminal=cron 
      type=CRED_ACQ msg=audit(1642205341.337:358): pid=4733 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:setcred acct="root" exe="/usr/sbin/cron" hostname=? addr=? terminal=cron res=
- environment/datasets/scenario/processing/logstash/auditd-index-template.json (235.4 KB)
      {
        "index_patterns": [
- environment/datasets/scenario1/processing/logstash/auditd-index-template.json (235.4 KB)
      {
        "index_patterns": [

## other: 9704 files (not categorized)