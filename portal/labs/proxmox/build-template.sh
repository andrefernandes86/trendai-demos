#!/usr/bin/env bash
# Build the Holodeck "attack targets" VM template on a Proxmox VE host.
# Run ONCE as root on the Proxmox node, then give Holodeck the template VM ID.
#
#   bash build-template.sh [VMID] [STORAGE] [BRIDGE]
#   e.g. bash build-template.sh 9100 local-lvm vmbr0
#
# The template is Ubuntu 24.04 (cloud image) with Docker and the QEMU guest
# agent (so Holodeck can read the VM's IP), and starts two deliberately
# vulnerable lab targets on boot: Apache Struts (CVE-2017-5638) on :8080 and
# the Vulnerable REST API on :5000. Keep clones on an isolated lab network.
#
# Holodeck sets each clone's SSH user, the console's SSH key and the IP
# (static or DHCP) through Proxmox cloud-init, so the provisioning below is
# VENDOR data: it runs alongside those settings instead of replacing them.
set -euo pipefail

VMID="${1:-9100}"
STORAGE="${2:-local-lvm}"
BRIDGE="${3:-vmbr0}"
IMG_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
IMG="/var/lib/vz/template/iso/holodeck-noble.img"
SNIP_DIR="/var/lib/vz/snippets"

command -v qm >/dev/null || { echo "Run this on a Proxmox VE node (qm not found)"; exit 1; }
qm status "$VMID" >/dev/null 2>&1 && { echo "VM $VMID already exists; pick another ID"; exit 1; }

mkdir -p "$(dirname "$IMG")" "$SNIP_DIR"
[ -f "$IMG" ] || wget -q -O "$IMG" "$IMG_URL"

# Snippets must be allowed on the 'local' storage for --cicustom.
if ! awk '/^dir: local$/{f=1;next} /^[a-z]+: /{f=0} f && /content/' /etc/pve/storage.cfg | grep -q snippets; then
  cur=$(awk '/^dir: local$/{f=1;next} /^[a-z]+: /{f=0} f && /content/{print $2}' /etc/pve/storage.cfg)
  pvesm set local --content "${cur:-iso,vztmpl,backup},snippets"
fi

# First-boot provisioning: Docker, guest agent, the two targets.
cat > "$SNIP_DIR/holodeck-targets.yaml" <<'CLOUD'
#cloud-config
package_update: true
packages: [docker.io, qemu-guest-agent]
write_files:
  - path: /opt/holodeck/vulnapi/app.py
    content: |
      from flask import Flask, request, jsonify
      import sqlite3
      app = Flask(__name__)
      DB = "/tmp/vulnerable.db"
      def init_db():
          c = sqlite3.connect(DB)
          c.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, password TEXT NOT NULL)")
          c.execute("CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, content TEXT NOT NULL, author_id INTEGER NOT NULL)")
          c.commit(); c.close()
      def query_db(q, args=(), one=False):
          c = sqlite3.connect(DB); cur = c.cursor(); cur.execute(q, args); rv = cur.fetchall(); c.commit(); c.close()
          return (rv[0] if rv else None) if one else rv
      @app.route("/register", methods=["POST"])
      def register():
          query_db("INSERT INTO users (username, password) VALUES (?, ?)", (request.form.get("username"), request.form.get("password")))
          return jsonify({"message": "registered"})
      @app.route("/posts", methods=["GET", "POST"])
      def posts():
          if request.method == "POST":
              t, b, a = request.form.get("title"), request.form.get("content"), request.form.get("author_id")
              query_db(f"INSERT INTO posts (title, content, author_id) VALUES ('{t}', '{b}', {a})")  # deliberately injectable
              return jsonify({"message": "Post created!"})
          return jsonify([{"id": p[0], "title": p[1], "content": p[2]} for p in query_db("SELECT * FROM posts")])
      @app.route("/")
      def index():
          return "Vulnerable API (Holodeck lab)"
      init_db()
      app.run(host="0.0.0.0", port=5000)
runcmd:
  - systemctl enable --now qemu-guest-agent docker
  - docker run -d --restart unless-stopped -p 8080:8080 --name holodeck-struts andrefernandes86/demo-apachestruts-target
  - docker run -d --restart unless-stopped -p 5000:5000 -v /opt/holodeck/vulnapi:/app -w /app --name holodeck-vulnapi python:3.12-slim sh -c "pip install -q flask && python app.py"
CLOUD

qm create "$VMID" --name holodeck-targets-template --memory 2048 --cores 2 \
  --net0 "virtio,bridge=$BRIDGE" --scsihw virtio-scsi-pci --agent enabled=1 --ostype l26 --tags holodeck
qm importdisk "$VMID" "$IMG" "$STORAGE" >/dev/null
qm set "$VMID" --scsi0 "$STORAGE:vm-$VMID-disk-0" --boot order=scsi0 --ide2 "$STORAGE:cloudinit" \
  --ipconfig0 ip=dhcp --ciuser holodeck --cicustom "vendor=local:snippets/holodeck-targets.yaml" --serial0 socket --vga serial0
qm resize "$VMID" scsi0 +8G
qm template "$VMID"
echo "Template ready: VM $VMID. In Holodeck → Infrastructure → Lab catalog → Proxmox, use Template VM ID $VMID."
