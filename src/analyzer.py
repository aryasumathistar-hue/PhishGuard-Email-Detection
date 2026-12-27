import os
import joblib

from detector import (
    detect_suspicious_keywords,
    detect_suspicious_links,
    detect_suspicious_sender,
    analyze_url_structure,
    analyze_domain_patterns,
    detect_brand_impersonation,
    analyze_email_headers,
    analyze_email_content_patterns
)


# ---------------- LOAD ML MODEL ----------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "phishing_model.joblib")

ml_model = joblib.load(MODEL_PATH)


# ---------------- EMAIL ANALYSIS ----------------

def analyze_email(email_text, sender_email="", headers=None):

    # Rule-based analysis

    keywords = detect_suspicious_keywords(email_text)
    links = detect_suspicious_links(email_text)
    sender_warnings = detect_suspicious_sender(sender_email)

    url_warnings = analyze_url_structure(email_text)
    domain_warnings = analyze_domain_patterns(email_text)
    brand_warnings = detect_brand_impersonation(email_text)
    header_warnings = analyze_email_headers(headers)
    content_warnings = analyze_email_content_patterns(email_text)

    rule_score = 0
    reasons = []

    if keywords:
        rule_score += min(len(keywords) * 5, 20)
        reasons.append(
            "Suspicious keywords detected: " + ", ".join(keywords)
        )

    if links:
        rule_score += min(len(links) * 20, 40)
        reasons.append(
            "Shortened URLs detected: " + ", ".join(links)
        )

    if sender_warnings:
        rule_score += min(len(sender_warnings) * 10, 20)
        reasons.extend(sender_warnings)

    if url_warnings:
        rule_score += min(len(url_warnings) * 15, 30)
        reasons.extend(url_warnings)

    if domain_warnings:
        rule_score += min(len(domain_warnings) * 15, 30)
        reasons.extend(domain_warnings)

    if brand_warnings:
        rule_score += min(len(brand_warnings) * 30, 50)
        reasons.extend(brand_warnings)

    if header_warnings:
        rule_score += min(len(header_warnings) * 5, 10)
        reasons.extend(header_warnings)

    if content_warnings:
        rule_score += min(len(content_warnings) * 20, 40)
        reasons.extend(content_warnings)

    rule_score = min(rule_score, 100)

    # Machine learning prediction

    ml_prediction = int(ml_model.predict([email_text])[0])

    ml_probability = ml_model.predict_proba([email_text])[0]

    # Identify probability using the model's actual class labels
    phishing_index = list(ml_model.classes_).index(1)

    phishing_probability = (
        float(ml_probability[phishing_index]) * 100
    )

    # Combined risk score

    risk_score = round(
        (phishing_probability * 0.70) +
        (rule_score * 0.30)
    )

    risk_score = min(risk_score, 100)

    # Classification

    if risk_score >= 65:
        classification = "PHISHING"

    elif risk_score >= 35:
        classification = "SUSPICIOUS"

    else:
        classification = "SAFE"

    # Detection reasons

    if ml_prediction == 1:
        reasons.append(
            f"ML model detected phishing-like content "
            f"({phishing_probability:.2f}% probability)"
        )

    reasons = list(dict.fromkeys(reasons))

    return {
        "classification": classification,
        "risk_score": risk_score,
        "reasons": reasons,
        "ml_prediction": ml_prediction,
        "ml_probability": round(phishing_probability, 2),
        "rule_score": rule_score,
        "keywords": keywords,
        "links": links,
        "sender_warnings": sender_warnings,
        "url_warnings": url_warnings,
        "domain_warnings": domain_warnings,
        "brand_warnings": brand_warnings,
        "header_warnings": header_warnings,
        "content_warnings": content_warnings
    }