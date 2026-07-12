# """
# QR Shield - Live Camera Feed Mode
# Scans webcam frames in real time, detects QR codes,
# runs full pipeline (decode + URL resolve + Google Safe Browsing + weighted risk scoring)
# and overlays verdict directly on the video feed.

# """

# import cv2
# import numpy as np
# import requests
# import time
# import os
# from dotenv import load_dotenv

# # Load API key from .env file
# load_dotenv()
# SAFE_BROWSING_KEY = os.getenv("SAFE_BROWSING_KEY")

# # --- Configuration ---
# EDGE_DENSITY_THRESHOLD = 0.065
# SCAN_COOLDOWN = 3

# def resolve_url(url):
#     """Follow redirect chain with retries."""
#     headers = {"User-Agent": "Mozilla/5.0"}

#     for attempt in range(3):
#         try:
#             response = requests.get(url, allow_redirects=True, timeout=8, stream=True, headers= headers)
#             response.close()
#             if response.url != url:
#                 return response.url
#         except:
#             time.sleep(0.5)
#     return url

# def check_safe_browsing(url):
#     """
#     Check URL against Google Safe Browsing API v4.
#     Returns True if URL is SAFE, False if MALICIOUS.
#     Falls back to True (safe) if API call fails, to avoid false positives.
#     """
#     if not SAFE_BROWSING_KEY:
#         print("[WARN] No Safe Browsing API key found. Skipping URL threat check.")
#         return True  # assume safe if no key configured

#     endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={SAFE_BROWSING_KEY}"

#     payload = {
#         "client": {"clientId": "qr-shield", "clientVersion": "1.0"},
#         "threatInfo": {
#             "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
#             "platformTypes": ["ANY_PLATFORM"],
#             "threatEntryTypes": ["URL"],
#             "threatEntries": [{"url": url}]
#         }
#     }

#     try:
#         response = requests.post(endpoint, json=payload, timeout=5)
#         result = response.json()
#         # If "matches" key exists in response, URL is flagged as malicious
#         if result.get("matches"):
#             return False  # malicious
#         return True  # clean
#     except:
#         return True  # if API fails, assume safe to avoid false positives

# def analyze_qr(image, points, data):
#     """
#     Run overlay detection + URL threat check.
#     Weighted risk scoring:
#     - URL flagged by Google Safe Browsing = +70 risk (highest signal)
#     - High edge density (physical overlay) = +30 risk
#     Score >= 60 = SUSPICIOUS, < 60 = CLEAN
#     """
#     # --- URL resolution ---
#     resolved = resolve_url(data)

#     # --- Google Safe Browsing check ---
#     url_safe = check_safe_browsing(resolved)

#     # --- Edge density / overlay check ---
#     corners = points.reshape(-1, 2).astype(int)
#     x_min, y_min = corners.min(axis=0)
#     x_max, y_max = corners.max(axis=0)

#     margin = 15
#     x1 = max(0, x_min - margin)
#     y1 = max(0, y_min - margin)
#     x2 = min(image.shape[1], x_max + margin)
#     y2 = min(image.shape[0], y_max + margin)

#     region = image[y1:y2, x1:x2]
#     gray = cv2.cvtColor(region, cv2.COLOR_BGR2GRAY)
#     edges = cv2.Canny(gray, 50, 150)

#     edge_density = np.count_nonzero(edges) / (edges.shape[0] * edges.shape[1])
#     overlay_suspicious = edge_density > EDGE_DENSITY_THRESHOLD

#     # --- Weighted risk score ---
#     risk_score = 0
#     if not url_safe:
#         risk_score += 70  # known malicious URL is the dominant signal
#     if overlay_suspicious:
#         risk_score += 30  # physical overlay adds risk

#     is_clean = risk_score < 60

#     return {
#         "data": data,
#         "resolved": resolved,
#         "url_safe": url_safe,
#         "edge_density": edge_density,
#         "overlay_suspicious": overlay_suspicious,
#         "risk_score": risk_score,
#         "clean": is_clean
#     }

# def draw_overlay(frame, points, verdict):
#     """Draw bounding box + verdict text on the frame."""
#     corners = points.reshape(-1, 2).astype(int)
#     color = (0, 200, 0) if verdict["clean"] else (0, 0, 255)

#     cv2.polylines(frame, [corners], isClosed=True, color=color, thickness=3)

#     x, y = corners[0]
#     cv2.rectangle(frame, (x, y - 70), (x + 320, y), (0, 0, 0), -1)

#     label = "CLEAN" if verdict["clean"] else "SUSPICIOUS"
#     cv2.putText(frame, f"QR: {label} (risk: {verdict['risk_score']}/100)", (x + 5, y - 50),
#                 cv2.FONT_HERSHEY_SIMPLEX, 0.65, color, 2)
#     cv2.putText(frame, f"Edge: {verdict['edge_density']:.4f} | URL safe: {verdict['url_safe']}", (x + 5, y - 30),
#                 cv2.FONT_HERSHEY_SIMPLEX, 0.45, (255, 255, 255), 1)

#     resolved_short = verdict["resolved"][:45] + "..." if len(verdict["resolved"]) > 45 else verdict["resolved"]
#     cv2.putText(frame, resolved_short, (x + 5, y - 10),
#                 cv2.FONT_HERSHEY_SIMPLEX, 0.4, (200, 200, 200), 1)

# def main():
#     cap = cv2.VideoCapture(0)
#     if not cap.isOpened():
#         print("[ERROR] Could not open camera.")
#         return

#     detector = cv2.QRCodeDetector()
#     last_scan_time = 0
#     last_data = ""
#     last_verdict = None

#     print("QR Code Detector Live — point camera at a QR code. Press Q to quit.\n")

#     while True:
#         ret, frame = cap.read()
#         if not ret:
#             break
#         frame = cv2.flip(frame, 1)

#         cv2.putText(frame, "QR Detector | Press Q to quit", (10, 25),
#                     cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2)

#         data, points, _ = detector.detectAndDecode(frame)

#         if data and points is not None and len(points) > 0 and cv2.contourArea(points.reshape(-1, 2).astype(int)) > 0:
#             now = time.time()
#             if data != last_data or (now - last_scan_time) > SCAN_COOLDOWN:
#                 print(f"Scanning: {data}")
#                 last_verdict = analyze_qr(frame, points, data)
#                 last_scan_time = now
#                 last_data = data

#                 status = "CLEAN" if last_verdict["clean"] else "SUSPICIOUS"
#                 print(f"  Resolved:     {last_verdict['resolved']}")
#                 print(f"  URL safe:     {last_verdict['url_safe']}")
#                 print(f"  Edge density: {last_verdict['edge_density']:.4f}")
#                 print(f"  Risk score:   {last_verdict['risk_score']}/100")
#                 print(f"  Verdict:      {status}\n")

#             if last_verdict:
#                 draw_overlay(frame, points, last_verdict)

#         cv2.imshow("QR Shield", frame)

#         if cv2.waitKey(1) & 0xFF == ord('q'):
#             break

#     cap.release()
#     cv2.destroyAllWindows()
#     print("QR Detector closed.")

# if __name__ == "__main__":
#     main()




#QR code detection tool
#uses the webcam to scan QR codes in real time and checks if they look tampered with+ gives them a safety rating
#also checks the URL against Google's threat database before flagging anything 

import cv2
import numpy as np
import requests
import time
import os
from dotenv import load_dotenv

#Loading the API key from a separate .env file so it doesnt get pushed to GitHub
load_dotenv()
safe_browsing_key = os.getenv("safe_browsing_key")

#if edge density goes above this, the qr border looks suspicious, like a sticker was put over it
#tested clean vs tampered QR codes to seeing where the numbers landed
edge_density_threshold = 0.065
#note to self: for irl appliation qr codes will have varying thresholds because of camera angles, glares, etc. so everything will be flagged as suspicious, look into it [fixed]


# wait 3 seconds before re scanning the same qr so we don't spam API calls
scan_cooldown = 3


def resolve_url(url):
    #a lot of qr codes give shortened urls that redirect somewhere else
    #this follows that redirect chain to find the actual destination
    #shortened urls getting flagged despite being legit like wikipedia, fix it [mostly fixed]
    #added a browser like user agent header bc some shortlink servies block pythin scripts 
    #tries 3 times before giving up with a short pause between attempts
    headers = {"User-Agent": "Mozilla/5.0"}
    for attempt in range(3):
        try:
            response = requests.get(url, allow_redirects=True, timeout=8, stream=True, headers=headers)
            response.close()
            if response.url != url:
                return response.url
        except:
            time.sleep(0.5)
    return url  #if all 3 attempts fail, just return the original url 

#this only gives back the url, so there's no way of figuring out what we're dealing with. need a way to redirecft the shortened urls to the actual urls [fixed]

def check_safe_browsing(url):
    #this sends the url to google's Safe Browsing API and checks if it's on their threat list
    #the API checks for malware, phishing, social engineering and unwanted software
    #If no API key is found it skips this check rather than blocking everything by default [needs fixing for future versions]
    if not safe_browsing_key:
        print("[WARN] No Safe Browsing API key found. Skipping URL threat check.")
        return True

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={safe_browsing_key}"

    
    payload = {
        "client": {"clientId": "qr-det", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    try:
        response = requests.post(endpoint, json=payload, timeout=5)
        result = response.json()
        #google returns a "matches" key if the url is flagged, empty response means it's clean
        if result.get("matches"):
            return False  #url is on the threat list
        return True  #url came back clean
    except:
        return False  #if the API call itself fails, assume sus to avoid potential mishaps


def analyze_qr(image, points, data):
    #main analysis function- checks both the url and the physical qr appearance
    #instead of simple pass/fail logic, a weighted score is used because camera glare kept causing false positives like mentioned above 
    #scoring:
    #url flagged by google = +70, if google says its bad, its BAD
    #physical overlay detected = +30 (cam glares, diff angles, low quality photos of qr codes)(will resolve the qr code and give website url)
    #score 60 or above = BAD

    resolved = resolve_url(data)
    url_safe = check_safe_browsing(resolved)

    #crop to just the qr code region + a small border around it
    #the border matters because that's where a sticker overlay should show up if there is one
    corners = points.reshape(-1, 2).astype(int)
    x_min, y_min = corners.min(axis=0)
    x_max, y_max = corners.max(axis=0)

    margin = 15  #pixels of buffer around the qr edge
    x1 = max(0, x_min - margin)
    y1 = max(0, y_min - margin)
    x2 = min(image.shape[1], x_max + margin)
    y2 = min(image.shape[0], y_max + margin)

    region = image[y1:y2, x1:x2]

    # Convert to grayscale first - Canny edge detection works on brightness not colour
    gray = cv2.cvtColor(region, cv2.COLOR_BGR2GRAY)

    # Canny finds sharp brightness changes in the image (i.e. edges)
    # A sticker overlay adds extra edges at its border that a normal printed QR wouldn't have
    edges = cv2.Canny(gray, 50, 150)

    #edge density = what percentage of pixels in the region are edges
    edge_density = np.count_nonzero(edges) / (edges.shape[0] * edges.shape[1])
    overlay_suspicious = edge_density > edge_density_threshold

    #calculate final risk score
    risk_score = 0
    if not url_safe:
        risk_score += 70
    if overlay_suspicious:
        risk_score += 30

    is_clean = risk_score < 60

    return {
        "data": data,
        "resolved": resolved,
        "url_safe": url_safe,
        "edge_density": edge_density,
        "overlay_suspicious": overlay_suspicious,
        "risk_score": risk_score,
        "clean": is_clean
    }


def draw_overlay(frame, points, verdict):
    #draws a coloured box around the detected qr and shows the verdict on screen
    #green = clean, red = sus
    corners = points.reshape(-1, 2).astype(int)
    color = (0, 200, 0) if verdict["clean"] else (0, 0, 255)

    cv2.polylines(frame, [corners], isClosed=True, color=color, thickness=3)

    x, y = corners[0]
    #note: text not visible on some backgrounds, fix it [fixed]
    #black rectangle behind text so it's readable on any background
    cv2.rectangle(frame, (x, y - 70), (x + 320, y), (0, 0, 0), -1)

    label = "CLEAN" if verdict["clean"] else "SUSPICIOUS"
    cv2.putText(frame, f"QR: {label} (risk: {verdict['risk_score']}/100)", (x + 5, y - 50),
                cv2.FONT_HERSHEY_SIMPLEX, 0.65, color, 2)
    cv2.putText(frame, f"Edge: {verdict['edge_density']:.4f} | URL safe: {verdict['url_safe']}", (x + 5, y - 30),
                cv2.FONT_HERSHEY_SIMPLEX, 0.45, (255, 255, 255), 1)

    resolved_short = verdict["resolved"][:45] + "..." if len(verdict["resolved"]) > 45 else verdict["resolved"]
    cv2.putText(frame, resolved_short, (x + 5, y - 10),
                cv2.FONT_HERSHEY_SIMPLEX, 0.4, (200, 200, 200), 1)


def main():
    #open the default webcam (index 0 = built-in camera)
    cap = cv2.VideoCapture(0)
    if not cap.isOpened():
        print("[ERROR] Could not open camera.")
        return

    detector = cv2.QRCodeDetector()
    last_scan_time = 0
    last_data = ""
    last_verdict = None

    print("QR Detector Live — point camera at a QR code. Press Q to quit.\n")

    while True:
        ret, frame = cap.read()
        if not ret:
            break

        frame = cv2.flip(frame, 1)

        cv2.putText(frame, "QR Detector | Press Q to quit", (10, 25),
                    cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2)

        data, points, _ = detector.detectAndDecode(frame)

        # The contourArea check prevents crashes on bad/partial frame detections
        # Sometimes the detector thinks it found a QR but the points are garbage - this filters those out
        if data and points is not None and len(points) > 0 and cv2.contourArea(points.reshape(-1, 2).astype(int)) > 0:
            now = time.time()

            #only re-analyze if it's a new QR or enough time has passed
            if data != last_data or (now - last_scan_time) > scan_cooldown:
                print(f"Scanning: {data}")
                last_verdict = analyze_qr(frame, points, data)
                last_scan_time = now
                last_data = data

                status = "CLEAN" if last_verdict["clean"] else "SUSPICIOUS"
                print(f"  Resolved:     {last_verdict['resolved']}")
                print(f"  URL safe:     {last_verdict['url_safe']}")
                print(f"  Edge density: {last_verdict['edge_density']:.4f}")
                print(f"  Risk score:   {last_verdict['risk_score']}/100")
                print(f"  Verdict:      {status}\n")

            if last_verdict:
                draw_overlay(frame, points, last_verdict)

        cv2.imshow("QR Detector", frame)

        if cv2.waitKey(1) & 0xFF == ord('q'):
            break

    cap.release()
    cv2.destroyAllWindows()
    print("QR Detector closed.")


if __name__ == "__main__":
    main()