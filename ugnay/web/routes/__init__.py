"""Feature route registration for the local web interface."""

from . import admin, auth, devices, network, reports, static


def handle_get(handler, path):
    for route in (auth.get, network.get, devices.get, reports.get, admin.get, static.get):
        if route(handler, path):
            return True
    return False


def handle_post(handler, path, data):
    for route in (auth.post, network.post, devices.post, admin.post):
        if route(handler, path, data):
            return True
    return False
