# Copyright (c) Meta Platforms, Inc. and affiliates.

import dataclasses
import json
import logging
import re
import time
import typing as t
from datetime import datetime, timedelta

from flask_openapi3 import APIBlueprint
from flask_openapi3.models import Tag
from flask import Response, abort, jsonify, request
from pydantic import BaseModel, ValidationError
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import HTTPException

from threatexchange.utils import dataclass_json
from threatexchange.signal_type.signal_base import SignalType
from threatexchange.exchanges import auth
from threatexchange.exchanges.signal_exchange_api import TSignalExchangeAPICls

from OpenMediaMatch import persistence
from OpenMediaMatch.utils import exchange_credentials, flask_utils
from OpenMediaMatch.utils.exchange_schema import exchange_api_schema
from threatexchange.storage.interfaces import (
    BankConfig as StoreBankConfig,
    SignalTypeIndexBuildCheckpoint,
)
from OpenMediaMatch.storage.interface import BankContentConfig
from OpenMediaMatch.blueprints import hashing
from OpenMediaMatch.schemas.curation import (
    BankConfig,
    BankContentResponse,
    BankCreateRequest,
    BankUpdateRequest,
    BankedContentMetadata,
    ExchangeConfig,
    ExchangeCredentialStatus,
    ExchangeUpdateRequest,
)
from OpenMediaMatch.schemas.shared import ErrorResponse, SuccessResponse


def five_years_from_now() -> int:
    return int(time.mktime((datetime.now() + timedelta(days=365 * 5)).timetuple()))


bp = APIBlueprint("curation", __name__, url_prefix="/c")
bp.register_error_handler(HTTPException, flask_utils.api_error_handler)


def _as_json(obj: t.Any) -> dict[str, t.Any]:
    """
    Convert a dataclass to what jsonify() accepts.

    Workaround for serializing enums and sets. The smarter way would be to
    override the root level json serializer, but that's a future project
    """
    return json.loads(dataclass_json.dataclass_dumps(obj))


# Banking


class BankPathParams(BaseModel):
    bank_name: str


class BankContentPathParams(BankPathParams):
    content_id: int


class ExchangePathParams(BaseModel):
    exchange_name: str


class ExchangeApiPathParams(BaseModel):
    api_name: str


@bp.get(
    "/banks",
    tags=[Tag(name="Banks")],
    responses={"200": {"description": "List of banks"}},
    summary="List banks",
    description="Get list of all banks",
)
def banks_index():
    storage = persistence.get_storage()
    return [_as_json(bank) for bank in storage.get_banks().values()]


@bp.get(
    "/bank/<bank_name>",
    tags=[Tag(name="Banks")],
    responses={"200": BankConfig, "404": ErrorResponse},
    summary="Get bank",
    description="Get bank configuration by name",
)
def bank_show_by_name(path: BankPathParams):
    bank_name = path.bank_name
    storage = persistence.get_storage()

    bank = storage.get_bank(bank_name)
    if not bank:
        abort(404, f"bank '{bank_name}' not found")
    return jsonify(_as_json(bank))


@bp.post(
    "/banks",
    tags=[Tag(name="Banks")],
    responses={"201": BankConfig, "400": ErrorResponse, "403": ErrorResponse},
    summary="Create bank",
    description="Create a new bank",
)
def bank_create(body: BankCreateRequest):
    if body.enabled_ratio is not None:
        enabled_ratio = body.enabled_ratio
    elif body.enabled is not None:
        enabled_ratio = 1.0 if body.enabled else 0.0
    else:
        enabled_ratio = 1.0
    return jsonify(_as_json(bank_create_impl(body.name, enabled_ratio))), 201


def bank_create_impl(name: str, enabled_ratio: float = 1.0) -> StoreBankConfig:
    bank = StoreBankConfig(name=name, matching_enabled_ratio=enabled_ratio)
    try:
        persistence.get_storage().bank_update(bank, create=True)
    except ValueError as e:
        abort(400, *e.args)
    except IntegrityError:
        abort(403, "Bank already exists")
    return bank


@bp.put(
    "/bank/<bank_name>",
    tags=[Tag(name="Banks")],
    responses={
        "200": BankConfig,
        "400": ErrorResponse,
        "403": ErrorResponse,
        "404": ErrorResponse,
    },
    summary="Update bank",
    description="Update bank configuration",
)
def bank_update(path: BankPathParams, body: BankUpdateRequest):
    bank_name = path.bank_name
    storage = persistence.get_storage()
    bank = storage.get_bank(bank_name)
    rename_from: t.Optional[str] = None
    if bank is None:
        abort(404, "Bank not found")

    try:
        if body.name is not None:
            rename_from = bank.name
            bank.name = body.name
        if body.enabled is not None:
            bank.matching_enabled_ratio = 1 if bool(body.enabled) else 0
        if body.enabled_ratio is not None:
            bank.matching_enabled_ratio = body.enabled_ratio

        storage.bank_update(bank, rename_from=rename_from)
    except ValueError as e:
        abort(400, *e.args)
    except IntegrityError:
        abort(403, "Bank name already exists")
    return jsonify(_as_json(bank))


@bp.delete(
    "/bank/<bank_name>",
    tags=[Tag(name="Banks")],
    responses={"200": SuccessResponse, "404": ErrorResponse},
    summary="Delete bank",
    description="Delete a bank",
)
def bank_delete(path: BankPathParams):
    bank_name = path.bank_name
    storage = persistence.get_storage()
    storage.bank_delete(bank_name)
    return {"message": "Done"}


def _validate_bank_add_metadata() -> t.Optional[BankedContentMetadata]:
    """Read metadata from JSON body or from form field 'metadata' (multipart uploads)."""
    metadata_raw: t.Any = None
    if request.is_json and isinstance(request.json, dict):
        metadata_raw = request.json.get("metadata")
    elif request.form and "metadata" in request.form:
        try:
            metadata_raw = json.loads(request.form["metadata"])
        except (ValueError, TypeError):
            abort(400, "metadata form field must be valid JSON")

    if metadata_raw is None:
        return None
    if not isinstance(metadata_raw, dict):
        abort(400, "metadata should be a json object")

    metadata_raw.pop("collab", None)

    try:
        return BankedContentMetadata(**metadata_raw)
    except ValidationError as e:
        abort(400, f"Invalid metadata: {str(e)}")
    return None  # unreachable; satisfies type checker


def _validate_note(note: t.Any) -> t.Optional[str]:
    """Validate a note value: must be a string of at most 255 characters or None."""
    if not note:
        return None
    if not isinstance(note, str):
        abort(400, "note should be a string")
    if len(note) > 255:
        abort(400, "note must be at most 255 characters")
    return note


def _validate_bank_add_note() -> t.Optional[str]:
    """Read note from JSON body or from form field 'note' (multipart uploads)."""
    note: t.Any = None
    if request.is_json and isinstance(request.json, dict):
        note = request.json.get("note")
    elif request.form and "note" in request.form:
        note = request.form["note"]

    return _validate_note(note)


def _get_bank_content_or_404(
    bank: StoreBankConfig, content_id: int
) -> BankContentConfig:
    contents = persistence.get_storage().bank_content_get([content_id])
    # Content in other banks gets the same 404 so IDs can't be probed across banks
    if not contents or contents[0].bank.name != bank.name:
        abort(404, f"content '{content_id}' not found")
    return contents[0]


@bp.get(
    "/bank/<bank_name>/content/<int:content_id>",
    tags=[Tag(name="Bank Content")],
    responses={"200": BankContentResponse, "404": ErrorResponse},
    summary="Get bank content",
    description="Get details of a specific content item in a bank",
)
def bank_get_content(path: BankContentPathParams):
    bank_name = path.bank_name
    content_id = path.content_id
    storage = persistence.get_storage()
    bank = storage.get_bank(bank_name)
    if not bank:
        abort(404, f"bank '{bank_name}' not found")
    include_signals = request.args.get("include_signals", "false").lower() == "true"
    include_metadata = request.args.get("include_metadata", "true").lower() == "true"
    content_config = _get_bank_content_or_404(bank, content_id)

    bank_schema = BankConfig(
        name=content_config.bank.name,
        matching_enabled_ratio=content_config.bank.matching_enabled_ratio,
    )
    signals_payload: t.Optional[dict[str, str]] = None
    if include_signals:
        signals = storage.bank_content_get_signals([content_id])
        if content_id in signals:
            signals_payload = dict(signals[content_id])

    collab_metadata: t.Optional[dict[str, list[str]]] = {
        key: list(values) for key, values in content_config.collab_metadata.items()
    } or None

    metadata_payload: t.Optional[BankedContentMetadata] = None
    if include_metadata:
        has_user_meta = bool(content_config.user_metadata)
        if has_user_meta or collab_metadata:
            try:
                user_kwargs = dict(content_config.user_metadata or {})
                user_kwargs.pop("collab", None)
                metadata_payload = BankedContentMetadata(
                    collab=collab_metadata, **user_kwargs
                )
            except (ValidationError, TypeError):
                logging.warning(
                    "Failed to deserialize metadata for content %d", content_id
                )

    response = BankContentResponse(
        id=content_config.id,
        disable_until_ts=content_config.disable_until_ts,
        original_media_uri=content_config.original_media_uri,
        bank=bank_schema,
        signals=signals_payload,
        metadata=metadata_payload,
        note=content_config.note,
    )

    content_response = response.model_dump(by_alias=True)
    if signals_payload is None:
        content_response.pop("signals", None)
    if metadata_payload is None:
        content_response.pop("metadata", None)
    if response.note is None:
        content_response.pop("note", None)

    return jsonify(content_response)


@bp.post(
    "/bank/<bank_name>/content",
    tags=[Tag(name="Bank Content")],
    responses={"201": BankContentResponse, "400": ErrorResponse, "404": ErrorResponse},
    summary="Add content to bank",
    description="Add content to a bank by URL or file upload with optional metadata",
)
def bank_add_content(path: BankPathParams):
    bank_name = path.bank_name
    """
    Add content to a bank by providing a URI to the content (via the `url`
    query parameter), or uploading a file (via multipart/form-data).

    @see OpenMediaMatch.blueprints.hashing hash_media()
    @see OpenMediaMatch.blueprints.hashing hash_media_from_form_data()

    Inputs:
     * The content to be banked, in one of these formats:
        1. URI via the `url` query parameter
        2. form-data with the proper MIME type set
     * Optional metadata about the file in the `metadata` query param as a
       json object. All keys are optional:
       {
        content_id:  as a string, assumed (but not enforced) to be unique
        content_uri: as a URI. This WILL NOT be automatically populated from
                     the `url` parameter without being populated, and is
                     intended to be used for the
        json:        as a json object, can be anything you plan to need in
                     the long term
       }

    Returns: the signatures created and id

    {
      'id': 1234,
      'signals': {
         'pdq': 'facefacefacefacefacefaceface',
         'vmd5': 'ecafecafecafecafecafecafecaf'
         ...
      }
    }
    """
    storage = persistence.get_storage()
    bank = storage.get_bank(bank_name)
    if not bank:
        abort(404, f"bank '{bank_name}' not found")

    metadata = _validate_bank_add_metadata()
    note = _validate_bank_add_note()

    url = request.args.get("url")

    # Url was passed as a query param?
    if url:
        hashes = hashing.hash_url_content(
            url,
            content_type_hint=request.args.get("content_type"),
            signal_type_names=request.args.get("types"),
        )
    # File uploaded via multipart/form-data?
    elif request.files:
        hashes = hashing.hash_media_from_form_data()
    else:
        abort(400, "Neither `url` nor multipart file upload was received")
    return _bank_add_signals(bank, hashes, metadata, note)


def _bank_add_signals(
    bank: StoreBankConfig,
    signal_type_to_signal_str: dict[str, str],
    metadata: t.Optional[BankedContentMetadata],
    note: t.Optional[str] = None,
) -> dict[str, t.Any]:
    if not signal_type_to_signal_str:
        abort(400, "No signals given")

    storage = persistence.get_storage()

    signals: dict[type[SignalType], str] = {}
    signal_type_cfgs = storage.get_signal_type_configs()
    for name, val in signal_type_to_signal_str.items():
        st = signal_type_cfgs.get(name)
        if st is None:
            abort(400, f"No such signal type {name}")
        try:
            signals[st.signal_type] = st.signal_type.validate_signal_str(val)
        except Exception as e:
            abort(400, f"Invalid {name} signal: {str(e)}")

    user_metadata: t.Optional[dict[str, t.Any]] = None
    if metadata is not None:
        user_metadata = metadata.model_dump(by_alias=True, exclude_none=True)
        if not user_metadata:
            user_metadata = None

    content_config = BankContentConfig(
        id=0,
        disable_until_ts=BankContentConfig.ENABLED,
        collab_metadata={},
        original_media_uri=None,
        bank=bank,
        user_metadata=user_metadata,
        note=note,
    )

    content_id = storage.bank_add_content(bank.name, signals, content_config)

    return {
        "id": content_id,
        "signals": {st.get_name(): val for st, val in signals.items()},
    }


@bp.put(
    "/bank/<bank_name>/content/<int:content_id>",
    tags=[Tag(name="Bank Content")],
    responses={"200": SuccessResponse, "400": ErrorResponse, "404": ErrorResponse},
    summary="Update bank content",
    description="Update metadata for a specific content item in a bank",
)
def bank_update_content(path: BankContentPathParams):
    bank_name = path.bank_name
    content_id = path.content_id
    """
    Update the metadata for a banked content item.

    Inputs:
        * disable_until_ts (optional): Unix timestamp in seconds.
    """
    storage = persistence.get_storage()
    bank = storage.get_bank(bank_name)
    if not bank:
        abort(404, f"bank '{bank_name}' not found")
    content = _get_bank_content_or_404(bank, content_id)
    data = request.get_json()

    try:
        if "disable_until_ts" in data:
            disable_until_ts = flask_utils.str_to_type(data["disable_until_ts"], int)
            if disable_until_ts < 0:
                abort(400, "disable_until_ts must be a non-negative integer")
            if disable_until_ts > five_years_from_now():
                abort(400, "disable_until_ts must be less than 5 years in the future")
            content.disable_until_ts = disable_until_ts
        if "note" in data:
            content.note = _validate_note(data["note"])
        storage.bank_content_update(content)
    except KeyError as e:
        abort(404, *e.args)
    return jsonify(_as_json(content))


@bp.delete(
    "/bank/<bank_name>/content/<int:content_id>",
    tags=[Tag(name="Bank Content")],
    responses={"200": SuccessResponse, "404": ErrorResponse},
    summary="Delete bank content",
    description="Remove a content item from a bank",
)
def bank_delete_content(path: BankContentPathParams):
    bank_name = path.bank_name
    content_id = path.content_id
    """
    Remove a signal from a bank.
    """
    storage = persistence.get_storage()
    bank = storage.get_bank(bank_name)
    if not bank:
        abort(404, f"bank '{bank_name}' not found")

    count = storage.bank_remove_content(bank.name, content_id)
    return {"deleted": count}


@bp.post(
    "/bank/<bank_name>/signal",
    tags=[Tag(name="Bank Content")],
    responses={"201": SuccessResponse, "400": ErrorResponse, "404": ErrorResponse},
    summary="Add signals to bank",
    description="Add content to bank by providing signal hashes directly",
)
def bank_add_as_signals(path: BankPathParams):
    bank_name = path.bank_name
    """
    Add a signal/hash directly to the bank.

    Most of the time you want to add by file, since you'll be able
    able to process the file in all of the techniques you have available.
    """
    storage = persistence.get_storage()
    bank = storage.get_bank(bank_name)
    if not bank:
        abort(404, f"bank '{bank_name}' not found")
    data = t.cast(dict[str, t.Any], request.json)
    note = _validate_note(data.pop("note", None))
    return _bank_add_signals(bank, data, None, note)


def _get_collab(name: str):
    storage = persistence.get_storage()
    collab = storage.exchange_get(name)
    if collab is None:
        abort(404, f"Exchange '{name}' not found")
    return collab


# Fetching/Exchanges (aka collaborations)
@bp.get(
    "/exchanges/apis",
    tags=[Tag(name="Exchanges")],
    responses={"200": {"description": "List of exchange API types"}},
    summary="List exchange API types",
    description="Get list of available exchange API types that can be configured",
)
def exchange_api_list() -> list[str]:
    exchange_apis = persistence.get_storage().exchange_apis_get_configs()
    return list(exchange_apis)


@bp.route("/exchanges/api/<string:api_name>", methods=["GET", "POST"])
def exchange_api_config_get_or_update(api_name: str) -> dict[str, t.Any]:
    storage = persistence.get_storage()
    api_cfg = storage.exchange_apis_get_configs().get(api_name)
    if api_cfg is None:
        abort(400, f"no such Exchange API '{api_name}'")

    if request.method == "POST":
        raw_json = request.json
        if not isinstance(raw_json, dict):
            abort(400, "this endpoint expects a json object payload")
        cred_json = raw_json.get("credential_json")
        if cred_json is not None:
            api_cfg.credentials = _parse_credential_json(
                api_cfg.api_cls, cred_json, require_valid=False
            )

        storage.exchange_api_config_update(api_cfg)

    return {
        "supports_authentification": issubclass(
            api_cfg.api_cls, auth.SignalExchangeWithAuth
        ),
        "has_set_authentification": api_cfg.credentials is not None,
    }


@bp.get(
    "/exchanges/api/<string:api_name>/schema",
    tags=[Tag(name="Exchanges")],
    responses={
        "200": {"description": "Schema for config (api_json) and optional credentials"},
        "400": ErrorResponse,
    },
    summary="Get exchange API schema",
    description=(
        "Returns field descriptors for the exchange type-specific config (api_json) "
        "and, if the API uses credentials, for credential_json. Use this to build "
        "dynamic forms instead of raw JSON textareas."
    ),
)
def exchange_api_schema_get(path: ExchangeApiPathParams):
    """
    Returns schema for creating an exchange of this type and (if applicable)
    for setting credentials.

    Response:
      - config_schema: { "fields": [ { "name", "type", "required", "default", "help", "choices" } ] }
      - credentials_schema: same shape or null if API does not use auth
    """
    storage = persistence.get_storage()
    api_types = storage.exchange_apis_get_installed()
    api_cls = api_types.get(path.api_name)
    if api_cls is None:
        abort(404, f"Exchange API '{path.api_name}' not found")
    return jsonify(exchange_api_schema(api_cls))


def _parse_credential_json(
    api_cls: TSignalExchangeAPICls, raw: t.Any, *, require_valid: bool = True
) -> t.Optional[auth.CredentialHelper]:
    try:
        return exchange_credentials.parse_credential_json(
            api_cls, raw, require_valid=require_valid
        )
    except exchange_credentials.CredentialValidationError as e:
        abort(400, str(e))
    return None  # unreachable. satisfies type checker


@bp.post(
    "/exchanges",
    tags=[Tag(name="Exchanges")],
    responses={"201": SuccessResponse, "400": ErrorResponse},
    summary="Create exchange",
    description=(
        "Create a new signal exchange configuration for collaborative sharing. "
        "JSON body fields: `bank` (name of the new import bank, "
        "/^[A-Z0-9_]+$/), `api` (exchange API type), `api_json` (optional "
        "exchange-specific config), and `credential_json` (optional "
        "credentials used only by this exchange, matching the API's "
        "credentials_schema; 400 if the API does not use credentials)."
    ),
)
def exchange_create():
    """
    Creates an exchange configuration
    Inputs:
     * Configuration name in CAPS_AND_UNDERSCORE (must not be the same as an existing bank name)
     * Exchange type
     * Exchange-specific arguments (depends on SignalExchangeAPI)
     * Optional credentials for this exchange only
    """
    data = request.get_json()
    bank = flask_utils.require_json_param("bank")
    api_json = data.get("api_json", {})
    api_type_name = data.get("api")
    raw_credential_json = data.get("credential_json")

    if not re.match("^[A-Z0-9_]+$", bank):
        abort(400, "Field `bank` must match /^[A-Z0-9_]+$/")

    if not isinstance(api_json, dict):
        abort(400, "Field `api_json` must be object")

    storage = persistence.get_storage()
    api_types = storage.exchange_apis_get_installed()

    if api_type_name is None:
        abort(400, "Field `api_type` is required")
    if api_type_name not in api_types:
        abort(400, f"No such exchange type '{api_type_name}'")
    api_type = api_types[api_type_name]

    # Rehydrate our dict with the expected fields
    api_json["name"] = bank
    api_json.setdefault("enabled", True)
    api_json["api"] = api_type_name

    try:
        cfg = dataclass_json.dataclass_load_dict(api_json, api_type.get_config_cls())
    except Exception as e:
        abort(400, f"Failed to parse `api_json` - {str(e)}")

    credentials = _parse_credential_json(api_type, raw_credential_json)
    if credentials is not None and not storage.exchange_credentials_supported():
        abort(501, "Storage does not support per-exchange credentials")

    storage.exchange_update(cfg, create=True)
    if credentials is not None:
        try:
            storage.exchange_set_credentials(cfg.name, credentials)
        except Exception as e:
            # Only the type: database errors can embed bound (secret) parameters
            logging.error(
                "Failed to store credentials for exchange %s: %s",
                cfg.name,
                type(e).__name__,
            )
            storage.exchange_delete(cfg.name)
            if isinstance(e, ValueError):
                abort(400, "Credentials are not valid for this exchange's API")
            abort(500, "Failed to store exchange credentials")

    return {"message": "Created successfully"}, 201


@bp.get(
    "/exchanges",
    tags=[Tag(name="Exchanges")],
    responses={"200": {"description": "List of exchange names"}},
    summary="List exchanges",
    description="Get list of all configured signal exchanges",
)
def exchange_list():
    """
    List all exchange configurations

    Returns: List of all exchange configuration names

    [
        "FAKE_EXCHANGE_1",
        "FAKE_EXCHANGE_2"
    ]
    """
    storage = persistence.get_storage()
    return [name for name in storage.exchanges_get()]


@bp.get(
    "/exchange/<string:exchange_name>",
    tags=[Tag(name="Exchanges")],
    responses={"200": ExchangeConfig, "404": ErrorResponse},
    summary="Get exchange",
    description=(
        "Get details of a specific exchange configuration, including "
        "`credential_status` (whether it has credentials and their source; "
        "never the values)"
    ),
)
def exchange_show_by_name(path: ExchangePathParams):
    """
    Gets a single exchange configuration by name
    Inputs:
      * Exchange configuration name
    Returns:
      * JSON serialization of configuration, includes exchange-specific metadata

    {
      'name': 'FAKE_EXCHANGE',
      'api': 'fb_threatexchange',
      'enabled': 1,
      ...
      'credential_status': {
        'supports_auth': true,
        'has_credentials': true,
        'source': 'exchange'
      }
    }
    """
    collab = _get_collab(path.exchange_name)
    ret = _as_json(collab)
    ret["credential_status"] = exchange_credentials.credential_status(
        persistence.get_storage(), collab
    )
    return jsonify(ret)


@bp.get(
    "/exchange/<string:exchange_name>/credentials",
    tags=[Tag(name="Exchanges")],
    responses={"200": ExchangeCredentialStatus, "404": ErrorResponse},
    summary="Get exchange credential status",
    description=(
        "Whether this exchange has credentials, and whether they are its own "
        "or a fallback (API-level, environment, file). Never returns values."
    ),
)
def exchange_credentials_get(path: ExchangePathParams):
    collab = _get_collab(path.exchange_name)
    return jsonify(
        exchange_credentials.credential_status(persistence.get_storage(), collab)
    )


@bp.post(
    "/exchange/<string:exchange_name>/credentials",
    tags=[Tag(name="Exchanges")],
    responses={
        "200": ExchangeCredentialStatus,
        "400": ErrorResponse,
        "404": ErrorResponse,
    },
    summary="Set exchange credentials",
    description=(
        "Set or clear the credentials used only by this exchange. JSON body: "
        '{"credential_json": {...}} matching the API\'s credentials_schema '
        "(see /c/exchanges/api/<api_name>/schema); null or {} clears them, so "
        "the exchange falls back to API-level or environment credentials. "
        "Returns the resulting credential status, never the values."
    ),
)
def exchange_credentials_update(path: ExchangePathParams):
    # Parsed by hand rather than with a pydantic body model, since pydantic
    # validation errors echo the (secret) input back to the caller.
    raw_json = request.get_json(silent=True)
    if not isinstance(raw_json, dict) or "credential_json" not in raw_json:
        abort(400, "this endpoint expects a json object with `credential_json`")
    if set(raw_json) != {"credential_json"}:
        abort(400, "unexpected fields; only `credential_json` is accepted")

    storage = persistence.get_storage()
    collab = _get_collab(path.exchange_name)
    api_cls = storage.exchange_apis_get_installed().get(collab.api)
    if api_cls is None:
        abort(400, f"Exchange API '{collab.api}' is not installed")
    credentials = _parse_credential_json(api_cls, raw_json["credential_json"])
    if not storage.exchange_credentials_supported():
        abort(501, "Storage does not support per-exchange credentials")
    try:
        storage.exchange_set_credentials(collab.name, credentials)
    except KeyError:
        abort(404, f"Exchange '{collab.name}' not found")
    except ValueError:
        abort(400, "Credentials are not valid for this exchange's API")
    return jsonify(exchange_credentials.credential_status(storage, collab))


@bp.get(
    "/exchange/<string:exchange_name>/status",
    tags=[Tag(name="Exchanges")],
    responses={"200": {"description": "Fetch status"}, "404": ErrorResponse},
    summary="Get exchange fetch status",
    description="Get fetch progress, last fetch result, and whether the exchange is enabled",
)
def exchange_get_fetch_status(path: ExchangePathParams):
    """
    Inputs:
      * Configuration name
    Return:
      * enabled: whether the exchange is fetched at all; the other fields
        keep the last recorded values while it is disabled
      * checkpoint_ts: progress timestamp of the stored checkpoint, or null
      * running_fetch_start_ts: when the in-progress fetch started, or null
      * last_fetch_complete_ts: when the last fetch finished, or null
      * last_fetch_succeeded: whether the last fetch finished without error
      * up_to_date: whether the last fetch reached the end of available data
      * fetched_items: number of items fetched

    {
        "enabled": true,
        "checkpoint_ts": 1692397000,
        "running_fetch_start_ts": null,
        "last_fetch_complete_ts": 1692397383,
        "last_fetch_succeeded": true,
        "up_to_date": true,
        "fetched_items": 0
    }
    """
    collab = _get_collab(path.exchange_name)
    status = persistence.get_storage().exchange_get_fetch_status(collab.name)
    return jsonify({**dataclasses.asdict(status), "enabled": collab.enabled})


@bp.put(
    "/exchange/<string:exchange_name>",
    tags=[Tag(name="Exchanges")],
    responses={"200": SuccessResponse, "400": ErrorResponse, "404": ErrorResponse},
    summary="Update exchange",
    description="Update an existing exchange configuration",
)
def exchange_update(path: ExchangePathParams, body: ExchangeUpdateRequest):
    """
    Edit exchange configuration

    Inputs:
      * Configuration name
      * enabled: bool

      At some point in the future may support more fields

    Returns:
      * JSON serialization of configuration, includes exchange-specific metadata

    {
      'name': 'FAKE_EXCHANGE',
      'api': 'fb_threatexchange',
      'enabled': true,
      ...
    }
    """
    collab = _get_collab(path.exchange_name)
    if body.enabled is not None:
        collab.enabled = body.enabled
    persistence.get_storage().exchange_update(collab, create=False)
    return Response(
        response=dataclass_json.dataclass_dump_dict(collab),
        status=200,
        mimetype="application/json",
    )


@bp.delete(
    "/exchange/<string:exchange_name>",
    tags=[Tag(name="Exchanges")],
    responses={"200": SuccessResponse, "404": ErrorResponse},
    summary="Delete exchange",
    description="Remove an exchange configuration",
)
def exchange_delete(path: ExchangePathParams):
    """
    Delete exchange configuration

    Inputs:
     * Exchange name

    Returns:
    {
      "message": "Exchange deleted",
    }
    """
    storage = persistence.get_storage()
    storage.exchange_delete(path.exchange_name)
    return {"message": "Exchange deleted"}


# Signal Types
@bp.get(
    "/signal_type",
    tags=[Tag(name="Configuration")],
    responses={"200": {"description": "List of signal type configurations"}},
    summary="List signal types",
    description="Get list of all signal types with their configuration",
)
def get_all_signal_types():
    """
    Lists all the signal type configs

    Returns: A list of all SignalType configs
    [
      {
        "enabled_ratio": 1.0,
        "name": "pdq"
      },
      {
        "enabled_ratio": 0.0,
        "name": "video_md5"
      }
    ]
    """
    return [
        {"name": c.signal_type.get_name(), "enabled_ratio": c.enabled_ratio}
        for c in persistence.get_storage().get_signal_type_configs().values()
    ]


@bp.put(
    "/signal_type/<signal_type_name>",
    tags=[Tag(name="Configuration")],
    responses={"200": SuccessResponse, "400": ErrorResponse, "404": ErrorResponse},
    summary="Update signal type",
    description="Update configuration for a specific signal type",
)
def update_signal_type_config(signal_type_name: str):
    """
    Update mutable fields of the signal type config

    Returns: The new value for the signal type config
    {
        "name": "pdq"
        "enabled_ratio": 1.0,
    }
    """
    enabled_ratio = flask_utils.str_to_type(
        flask_utils.require_json_param("enabled_ratio"), float
    )
    persistence.get_storage().create_or_update_signal_type_override(
        signal_type_name, enabled_ratio
    )
    return jsonify({"name": signal_type_name, "enabled_ratio": enabled_ratio}), 204


@bp.get(
    "/signal_type/index",
    tags=[Tag(name="Configuration")],
    responses={"200": {"description": "Index status for all signal types"}},
    summary="Signal type index status",
    description="Get the index build status for all signal types",
)
def signal_type_index_status() -> dict[str, dict[str, t.Any]]:
    """
    Get the index status for signal types.

    Example return: The new value for the signal type config
    {
        "db_size": 153,
        "index_size": 150,
        "index_out_of_date": true,
        "newest_db_item": 1700236661,
        "index_built_to": 1700236641,
    }
    """
    storage = persistence.get_storage()
    signal_types = storage.get_signal_type_configs()
    signal_type = request.args.get("signal_type")
    if signal_type is not None:
        if signal_type not in signal_types:
            abort(400, f"No such signal type '{signal_type}'")
        signal_types = {signal_type: signal_types[signal_type]}

    ret = {}
    for name, config in signal_types.items():
        last = storage.get_last_index_build_checkpoint(
            config.signal_type,
        )
        tar = storage.get_current_index_build_target(
            config.signal_type,
        )
        if tar is None:
            tar = SignalTypeIndexBuildCheckpoint.get_empty()
        if last is None:
            last = SignalTypeIndexBuildCheckpoint.get_empty()
        ret[name] = {
            "db_size": tar.total_hash_count,
            "index_size": last.total_hash_count,
            "index_out_of_date": last != tar,
            "newest_db_item": tar.last_item_timestamp,
            "index_built_to": last.last_item_timestamp,
        }
    return ret


# Content Types
@bp.get(
    "/content_type",
    tags=[Tag(name="Configuration")],
    responses={"200": {"description": "List of content type configurations"}},
    summary="List content types",
    description="Get list of all content types with their configuration",
)
def get_all_content_types():
    """
    Lists all the signal type configs

    Returns: A list of all SignalType configs
    [
        {
            "enabled": true,
            "name": "photo"
        },
        {
            "enabled": true,
            "name": "video"
        }
    ]
    """
    return [
        {"name": c.content_type.get_name(), "enabled": c.enabled}
        for c in persistence.get_storage().get_content_type_configs().values()
    ]


@bp.route("/signal_type/<signal_type_name>", methods=["PUT"])
def update_content_type_config(signal_type_name: str):
    """
    Update mutable fields of the content type config

    Returns: The new value for the signal type config
    {
        "name": "pdq"
        "enabled": true,
    }
    """
    abort(501, "unimplemented")
