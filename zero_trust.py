def access_decision(risk_score):
    if risk_score > 60:
        return "DENY"
    elif risk_score > 30:
        return "CHALLENGE MFA"
    else:
        return "ALLOW"
