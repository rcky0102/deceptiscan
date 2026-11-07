"""JSON endpoints that proxy PSGC lookups for the registration form."""

from flask import Blueprint, jsonify, request

from app.services import psgc

address_bp = Blueprint("address", __name__, url_prefix="/address")


def _respond(loader):
    try:
        return jsonify(loader())
    except psgc.PsgcError as exc:
        return jsonify({"error": str(exc)}), 502


@address_bp.get("/regions")
def regions():
    return _respond(psgc.get_regions)


@address_bp.get("/provinces")
def provinces():
    return _respond(
        lambda: psgc.get_province_options(request.args.get("region"))
    )


@address_bp.get("/cities")
def cities():
    return _respond(
        lambda: psgc.get_cities(
            region_code=request.args.get("region"),
            province_code=request.args.get("province"),
        )
    )


@address_bp.get("/barangays")
def barangays():
    return _respond(lambda: psgc.get_barangays(request.args.get("city")))
