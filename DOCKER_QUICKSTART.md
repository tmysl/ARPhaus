# Docker Quick Start Guide

## First Time Setup

1. Create the data directory:
```bash
mkdir -p data
```

2. (Optional) Create a `.env` file for custom configuration:
```bash
cp .env.example .env
# Edit .env and change SECRET_KEY
```

3. Build and start the container:
```bash
docker-compose up -d
```

4. Create an admin user:
```bash
docker-compose exec arphaus-scanner uv run create_admin.py
```

5. Access the application at http://localhost:5001

## Daily Usage

Start the scanner:
```bash
docker-compose up -d
```

Stop the scanner:
```bash
docker-compose down
```

View logs:
```bash
docker-compose logs -f
```

## Maintenance

Rebuild after code changes:
```bash
docker-compose up -d --build
```

Reset database (WARNING: deletes all data):
```bash
docker-compose down
rm -rf data/
mkdir -p data
docker-compose up -d
docker-compose exec arphaus-scanner uv run create_admin.py
```

## Troubleshooting

Check container status:
```bash
docker-compose ps
```

Enter the container:
```bash
docker-compose exec arphaus-scanner /bin/bash
```

Check logs for errors:
```bash
docker-compose logs --tail=100
```
