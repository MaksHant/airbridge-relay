# Moved: `relay/` in the AirBridge repository

The relay server now lives together with the apps, in one repository:

**https://github.com/MaksHant/AirBridge/tree/main/relay**

```bash
git clone https://github.com/MaksHant/AirBridge
cd AirBridge/relay
cp .env.example .env      # or copy the .env you already have
docker compose up -d --build
```

This repository is kept only as history; nothing here is updated any more.
