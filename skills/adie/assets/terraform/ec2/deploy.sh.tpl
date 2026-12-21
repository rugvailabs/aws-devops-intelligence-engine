set -euo pipefail
mkdir -p /tmp/adie-deploy
cd /tmp/adie-deploy
aws s3 cp "s3://${artifact_bucket}/{{ ArtifactKey }}" artifact.zip --region ${region}
echo "{{ ArtifactSha256 }}  artifact.zip" | sha256sum -c -
rm -rf /opt/app
mkdir -p /opt/app
unzip -q -o artifact.zip -d /opt/app
rm -f /opt/app/.env
touch /opt/app/.env
chmod 600 /opt/app/.env
chown root:root /opt/app/.env
%{ if has_secrets ~}
aws ssm get-parameters-by-path --region ${region} --path "${secrets_path}" --recursive --with-decryption --query "Parameters[].[Name,Value]" --output text | while IFS=$'\t' read -r name value; do
  key=$(basename "$name")
  printf '%s=%s\n' "$key" "$value" >> /opt/app/.env
done
%{ endif ~}
command -v nginx >/dev/null 2>&1 || dnf install -y nginx
command -v ${runtime_check} >/dev/null 2>&1 || dnf install -y ${runtime_package}
cat > /etc/systemd/system/adie-app.service <<'UNIT'
[Unit]
Description=ADIE-managed application
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/app
EnvironmentFile=/opt/app/.env
Environment=PORT=${app_port}
ExecStart=${exec_start}
Restart=on-failure
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/nginx/conf.d/adie-app.conf <<'NGINX'
server {
    listen 80;
    location / {
        proxy_pass http://127.0.0.1:${app_port};
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
NGINX
systemctl daemon-reload
systemctl enable --now adie-app
systemctl enable --now nginx
systemctl restart nginx
systemctl restart adie-app
