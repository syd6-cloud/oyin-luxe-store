# Oyin Luxe Store

Online storefront for Oyin Luxe, a perfume and skincare shop, plus a small shop API and admin panel.

- **Storefront** (`frontend/`): landing page and shop page with product grid, category and brand filters, search, product variants and sizes, cart, checkout, order tracking, wishlist, reviews and WhatsApp ordering.
- **Shop API** (`api/app.py`): FastAPI + SQLite backend for products, orders, order tracking, reviews and settings.
- **Admin panel** (`api/admin.html`): manage products and images, orders, reviews, delivery areas and shop settings.

## Screenshots

![Oyin Luxe shop page](screenshots/shop.png)

## Features

- Product catalogue with variants (for example scent versions) and sizes
- Cart and checkout with delivery area and fee
- Order tracking by order number and phone number
- Payment options: bank transfer, pay on delivery, and Paystack (keys are entered in the admin panel and stored in the database, never in the code)
- WhatsApp order links
- Admin login with a hashed password (scrypt) and rate limiting on failed logins
- Basic monitoring of errors and health in the admin panel

## Tech stack

- Frontend: HTML, CSS and vanilla JavaScript
- Backend: Python, FastAPI, uvicorn
- Database: SQLite

## Run locally

Requires Python 3.11 or newer.

```bash
git clone https://github.com/syd6-cloud/oyin-luxe-store.git
cd oyin-luxe-store/api
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

# create a random key used to sign admin sessions
python -c "import secrets;print(secrets.token_hex(32))" > secret.key

# set the admin password
python setpw.py "choose-a-strong-password"

# start the app (serves the storefront and the API together)
uvicorn app:app --host 127.0.0.1 --port 8000
```

Then open:

- Storefront: http://127.0.0.1:8000/
- Shop page: http://127.0.0.1:8000/shop.html
- Admin panel: http://127.0.0.1:8000/admin

The database (`oyin.db`), uploads and `secret.key` are created in the `api/` folder, or in the folder set by `OYIN_BASE`. They are ignored by git.

The shop page has a built-in product list with images, so products show even before anything is added in the admin panel.

## Configuration

Copy `.env.example` for the optional settings. No API keys are stored in this repository. The WhatsApp number in the storefront is a placeholder (`2348000000000`); replace it with the shop's number.

## Notes

This is a showcase copy of the storefront and shop API. The separate invoice generator is not included.
