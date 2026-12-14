from security_gateway.auth_manager import load_device_config

# sensors we know how to validate; each maps to a default safe range
# used only if a device's config doesn't specify that sensor
DEFAULT_LIMITS = {
    "temperature": {"min": 20, "max": 40},
    "humidity": {"min": 20, "max": 90},
    "gas": {"min": 0, "max": 400},
    "pressure": {"min": 950, "max": 1050},
    "battery": {"min": 3.0, "max": 4.2},
}


def device_limits_for(device_id):
    config = load_device_config().get(device_id) or {}
    if config.get("limits"):
        return config["limits"]
    if "min_temp" in config or "max_temp" in config:
        return {
            "temperature": {"min": config.get("min_temp", 20), "max": config.get("max_temp", 40)}
        }
    return {}


def digital_twin_check(device_id, readings):
    """
    readings: dict of sensor_name -> value, e.g.
              {"temperature": 25, "humidity": 45, "gas": 120}
    Any missing sensor is skipped (not every device has every sensor).
    Returns (is_ok: bool, violations: list[str]).
    """

    if isinstance(readings, (int, float)):
        # backward-compat: caller passed a bare temperature value
        readings = {"temperature": readings}

    device_limits = device_limits_for(device_id)

    violations = []

    for sensor, value in readings.items():
        if value is None:
            continue

        limits = device_limits.get(sensor) or DEFAULT_LIMITS.get(sensor)
        if limits is None:
            continue  # unknown sensor type, nothing to validate against

        if value < limits["min"] or value > limits["max"]:
            violations.append(
                f"{sensor}={value} outside expected range [{limits['min']}, {limits['max']}]"
            )

    return (len(violations) == 0, violations)
