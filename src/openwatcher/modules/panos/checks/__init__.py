"""CIS PAN-OS benchmark check functions.

Each check function has the signature::

    def check_X_Y_Z(config: PANOSConfig) -> Finding | None

Returning ``None`` means the control passed. Returning a ``Finding``
means a deviation was detected.
"""
