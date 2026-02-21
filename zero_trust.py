def zero_trust_decision(risk):
    if risk < 40:
        return "ALLOW"
    elif risk < 70:
        return "STEP-UP"
    else:
        return "DENY"