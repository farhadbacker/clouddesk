#!/usr/bin/env bash
# CloudDesk EC2 Deployment Setup Script
# Tested on Ubuntu 22.04 / 24.04 LTS (Free Tier compatible)
set -euo pipefail

echo "=========================================="
echo " CloudDesk EC2 Automated Setup"
echo "=========================================="

echo "==> [1/4] Updating package indexes..."
sudo apt-get update -y
sudo apt-get install -y ca-certificates curl gnupg git

echo "==> [2/4] Setting up official Docker repository..."
sudo install -m 0755 -d /etc/apt/keyrings
if [ ! -f /etc/apt/keyrings/docker.gpg ]; then
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    sudo chmod a+r /etc/apt/keyrings/docker.gpg
fi

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt-get update -y
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

echo "==> [3/4] Adding current user to docker group..."
sudo usermod -aG docker "$USER" || true

echo "=========================================="
echo " Docker installation complete!"
echo "=========================================="
echo ""
echo "Next steps to run CloudDesk on this EC2 instance:"
echo "1. Log out and log back in (or run 'newgrp docker') to apply docker group permissions."
echo "2. Clone your repository: git clone <your-repo-url> && cd clouddesk"
echo "3. Copy environment configuration: cp .env.example .env"
echo "4. In .env, set:"
echo "     WEB_PORT_BINDING=0.0.0.0:5000"
echo "     SESSION_COOKIE_SECURE=false"
echo "     SECRET_KEY=<generate-a-random-32-char-key>"
echo "     POSTGRES_PASSWORD=<strong-db-password>"
echo "5. Start the stack: docker compose up -d --build"
echo "6. Run migrations:  docker compose exec web flask db upgrade"
echo "7. Create admin:    docker compose exec web flask account create-admin"
echo ""
