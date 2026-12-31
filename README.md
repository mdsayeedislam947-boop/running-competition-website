# Running Competition Registration Website

Registration form + UPI QR fee payment + auto-generated slip, with a
password-protected Organizer panel. Zero dependencies — only Node.js (>=18).

## Run on your computer

```
node server.js
```

Then open http://localhost:3000

First time: open the **Organizer** tab, set your password, fill competition
name / date / venue / categories / entry fee / your UPI ID, upload your
payment QR code image (compulsory — registration cannot open without it), tick
**Registration Open**, and save. Then share the website link with runners.

## How it works

- Runner fills the form (Name, Age, Gender, Father name, Mobile, Aadhaar
  number + Aadhaar photo/PDF upload, Address, Category, Fit/Unfit,
  "I will obey all competition rules ✓"). Unfit runners cannot register.
- Runner pays the entry fee by scanning your uploaded UPI QR image or tapping
  PhonePe / Google Pay / Paytm / Other UPI app, then enters the
  Transaction ID (UTR) and uploads the payment screenshot (both compulsory).
- A slip with bib number (RC-0001, RC-0002, ...) is generated instantly.
  It opens at its own link and can be downloaded as PNG, shared, or
  printed / saved as PDF. Runners can reopen it anytime in **My Slip**
  with bib number + mobile. Aadhaar on the slip is masked
  (XXXX XXXX last 4).
- Organizer logs in with password to see all registrations (full Aadhaar
  number + uploaded file visible only there), verify/reject each UPI
  payment (slip shows "verification pending" until verified, because a
  QR alone cannot confirm payment), download each registration as a
  filled form, download all forms, and export the list as CSV.

## Put it online free (Render)

1. Create a free account at https://render.com
2. Put this folder in a GitHub repository, or use Render's manual deploy.
3. On Render: **New + → Web Service**, connect the repo. Render reads
   `render.yaml` automatically (free plan, start command `node server.js`).
4. You get a free link like `https://running-competition.onrender.com` —
   share that link on WhatsApp. If the name is taken, Render adds a suffix.

## Important: data backup

All data is stored in the `data/` folder (`data.json` + uploaded Aadhaar
files in `data/uploads/`). On free hosting (Render free plan) the disk is
temporary — **data can be lost when the service restarts or redeploys**.
Download the CSV list and forms regularly from the Organizer panel as
backup, and move to a paid plan / real database before depending on it
for a big event.
