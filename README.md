🛡️ ThreatScan CLI

Dockerized Python CLI to monitor processes and detect malware via SHA-256 hashes, logging detections to MySQL.

⚡ Features

Scan running processes for malware

Kill infected processes

Logs detections to MySQL

User registration & login

Fully Dockerized

🐳 Quick Start

Make sure malwarehashes.txt exists in the project directory.

Build and run:

docker compose up --build

Interact with the scanner:

docker compose run --rm -it app

Register or login, then monitoring starts automatically.

📖 View Logs
docker exec -it threatscan_db mysql -uroot -proot threatscan
SELECT * FROM logs ORDER BY timestamp DESC;

Or watch real-time alerts:

docker logs -f threatscan_app
⚙️ Notes

Runs on Linux with Docker, needs privileged access for process monitoring

Update malwarehashes.txt to add new malware hashes
