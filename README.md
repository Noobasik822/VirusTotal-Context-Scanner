# VirusTotal Context Scanner

A small Windows utility for checking files through VirusTotal — just right-click a file in File Explorer and see the result.

## What it does
- Adds an option to the Windows context menu
- Supports Ukrainian, Russian, and English
- Scans files using the VirusTotal API

## How to get a VirusTotal API key
1. Go to [virustotal.com](https://www.virustotal.com/) and sign in or create a free account.
2. Click your profile icon in the top-right corner and open **API key**.
3. Copy your key (keep it private and don't commit it to GitHub).

## How to run it
1. Extract `VTCS(VirusTotalContextScanner).zip` somewhere convenient.
2. Run `vtcs.exe` and paste your VirusTotal API key (it saves locally in the config file).
3. If needed, toggle the context menu switch inside the app so the path updates.

Or just open `vtcs.py` if you want to check the code or run it with Python (`pip install -r requirements.txt`).

## Note
The source code is open so anyone can look through it and see there is nothing sketchy inside. Built with AI help.
