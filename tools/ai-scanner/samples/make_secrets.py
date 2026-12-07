"""Write the Code Security demo's "leaked credentials" at image build time.

Every value is random: realistic in shape (so the secret scanner recognises
it) but not a real credential. Generated in the image, never committed.
"""
import base64
import os
import secrets
import string

AZ = string.ascii_uppercase + string.digits
ALNUM = string.ascii_letters + string.digits
pick = lambda chars, n: "".join(secrets.choice(chars) for _ in range(n))  # noqa: E731

aws_id = "AKIA" + pick(AZ, 16)
aws_secret = pick(ALNUM + "/+", 40)
github = "ghp_" + pick(ALNUM, 36)
slack = "xoxb-" + pick(string.digits, 12) + "-" + pick(string.digits, 12) + "-" + pick(ALNUM, 24)
body = base64.b64encode(secrets.token_bytes(900)).decode()
pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\n-----END RSA PRIVATE KEY-----"

out = os.path.join(os.path.dirname(__file__), "vulnerable-app", "config")
os.makedirs(out, exist_ok=True)
with open(os.path.join(out, "settings.py"), "w") as f:
    f.write(
        "# Leaked credentials for the Code Security demo (random, generated at build; not real)\n"
        f'AWS_ACCESS_KEY_ID = "{aws_id}"\n'
        f'AWS_SECRET_ACCESS_KEY = "{aws_secret}"\n'
        f'GITHUB_TOKEN = "{github}"\n'
        f'SLACK_BOT_TOKEN = "{slack}"\n'
        f'DEPLOY_KEY = """{pem}"""\n'
    )
print("wrote demo secrets to", out)
