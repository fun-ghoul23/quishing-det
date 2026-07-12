## **QUISHING DETECTOR**

A real-time computer vision tool that detects physical QR code overlay tampering and checks URLs against Google's threat intelligence database. 
What it does: Scans QR codes live via webcam, follows shortened URL redirect chains to find the actual destination, checks URLs against Google Safe Browsing API, detects physical sticker overlays using Canny edge detector, and uses weighted risk scoring to avoid false positives from camera glare.

## Setup  
1. Clone this repo  
2. Create a virtual environment: python -m venv venv
3. Activate it: venv\Scripts\activate
4. Install dependencies: pip install opencv-python requests python-dotenv numpy
5. Create a .env file with your Google Safe Browsing API key: SAFE_BROWSING_KEY=your_key_here
   (API key can be generated via Google Cloud Console)
6. Run: python cam.py  

## Usage  
Point your webcam at any QR code. Press Q to quit.
Green indicates a safe URL.
Red indicates a malicious URL.
