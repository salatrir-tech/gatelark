# Gatelark (early version 0.1, GPLv2 or later)

Self-hosted risk scoring for signups, with a WordPress plugin for WooCommerce.

- `gatelark/`: the API server (Python, FastAPI). Rules engine, dashboard at `/dashboard`, CSV export.
- `sdk/`: a small Python client.
- `wordpress/gatelark-signup-check/`: the "Gatelark Signup Check for WooCommerce" plugin.
- `tests/`: synthetic-scenario tests and a WordPress Playground test blueprint.

Run the API: `pip install fastapi uvicorn` then `GATELARK_DEV_KEY=your-secret uvicorn gatelark.app:app --port 8000`

Status: early. Tested only on synthetic scenarios and a local WordPress + WooCommerce test. No accuracy or false-positive figures from real traffic. Data is kept in memory and lost on restart. Thresholds are placeholders. There is no hosted service. Start the plugin in Shadow mode.

Defensive use only. Parts of this code and its docs were written with AI assistance and reviewed by the author. Provided as is, without warranty.
