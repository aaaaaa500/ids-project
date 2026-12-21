def get_level(probability):
    """
    Turns attack probability into a risk level.
    Превращает вероятность атаки в уровень риска.
    """
    if probability >= 0.9:
        return "HIGH"
    if probability >= 0.7:
        return "MEDIUM"
    if probability >= 0.5:
        return "LOW"
    return "NORMAL"  # below 0.5: no action 