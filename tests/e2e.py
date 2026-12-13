import re, smtplib, socket, ssl, urllib.request, sys
http, smtp_port = sys.argv[1], int(sys.argv[2])
req = urllib.request.Request(f"http://{http}/bait", headers={"X-Real-IP": "198.51.100.10", "X-Original-URI": "/api/.env", "User-Agent": "scanner/1.0"})
env = urllib.request.urlopen(req).read().decode()
user = re.search(r"^MAIL_USERNAME=(.*)$", env, re.M).group(1); pw = re.search(r"^MAIL_PASSWORD=(.*)$", env, re.M).group(1)
print("bait ok:", "MAIL_HOST=" in env and user.startswith("noreply-"))

class ProxySMTP(smtplib.SMTP):
    def _get_socket(self, host, port, timeout):
        s = socket.create_connection((host, port), timeout)
        s.sendall(b"PROXY TCP4 203.0.113.50 10.0.0.1 40000 587\r\n")
        return s
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
s = ProxySMTP("127.0.0.1", smtp_port, local_hostname="client.test", timeout=10); s.starttls(context=ctx); s.ehlo()
code, _ = s.login(user, pw); print("decoy login:", code)
s.sendmail("a@example.org", ["victim@example.org"], "Subject: test\r\n\r\nhello"); print("mail swallowed: ok"); s.quit()
s = ProxySMTP("127.0.0.1", smtp_port, local_hostname="client.test", timeout=10); s.starttls(context=ctx); s.ehlo()
try: s.login("admin", "admin")
except smtplib.SMTPAuthenticationError as e: print("wrong login:", e.smtp_code)
s.quit()
s = smtplib.SMTP("127.0.0.1", smtp_port, local_hostname="client.test", timeout=10)
try: s.sendmail("a@example.org", ["b@example.org"], "x")
except smtplib.SMTPException as e: print("relay without auth refused:", type(e).__name__)
