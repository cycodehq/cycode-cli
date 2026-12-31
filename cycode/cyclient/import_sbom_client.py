import dataclasses
from pathlib import Path
from urllib.parse import quote

from requests import Response

from cycode.cli.cli_types import BusinessImpactOption
from cycode.cli.exceptions.custom_exceptions import HttpUnauthorizedError, RequestHttpError
from cycode.cyclient import models
from cycode.cyclient.cycode_client_base import CycodeClientBase


@dataclasses.dataclass
class ImportSbomParameters:
    Name: str
    Vendor: str
    BusinessImpact: BusinessImpactOption | None
    Labels: list[str] | None
    Owners: list[str] | None

    def _owners_to_ids(self) -> list[str]:
        return []

    def to_request_form(self) -> dict:
        form_data = {}
        for field in dataclasses.fields(self):
            key = field.name
            val = getattr(self, key)
            if val is None or len(val) == 0:
                continue
            if isinstance(val, list):
                form_data[f'{key}[]'] = val
            else:
                form_data[key] = val
        return form_data


class ImportSbomClient:
    IMPORT_SBOM_REQUEST_PATH: str = 'v4/sbom/import'
    REPLACE_SBOM_REQUEST_PATH: str = 'v4/sbom/import/{sbom_id}/replace'
    GET_USER_ID_REQUEST_PATH: str = 'v4/members'

    def __init__(self, client: CycodeClientBase) -> None:
        self.client = client

    def request_sbom_import_execution(self, params: ImportSbomParameters, file_path: Path) -> str | None:
        """Import an SBOM and return its ID, or None if the server is too old to return one."""
        if params.Owners:
            owners_ids = self.get_owners_user_ids(params.Owners)
            params.Owners = owners_ids

        response = self._upload(self.IMPORT_SBOM_REQUEST_PATH, file_path, params.to_request_form())
        if response.status_code != 201:
            raise RequestHttpError(response.status_code, response.text, response)

        return self._parse_sbom_id(response)

    def request_sbom_replace_execution(self, sbom_id: str, file_path: Path) -> str:
        """Replace the file of an imported SBOM and return the new ID of the SBOM."""
        # An ID contains the SBOM name, so it can have slashes and other characters that are special in a URL.
        url_path = self.REPLACE_SBOM_REQUEST_PATH.format(sbom_id=quote(sbom_id, safe=''))

        response = self._upload(url_path, file_path)
        new_sbom_id = self._parse_sbom_id(response)
        if new_sbom_id is None:
            raise RequestHttpError(response.status_code, 'The response does not contain the new SBOM ID', response)

        return new_sbom_id

    def _upload(self, url_path: str, file_path: Path, form_data: dict | None = None) -> Response:
        try:
            return self.client.post(
                url_path=url_path,
                data=form_data,
                # Bytes and not a file object: a request repeated after a token refresh would send an empty file.
                files={'File': (file_path.name, file_path.read_bytes())},
                # The server may have finished a request that failed on our side. Repeating an import creates
                # a duplicate, and repeating a replace fails because the ID has already been replaced.
                retry_on_failure=False,
            )
        except HttpUnauthorizedError:
            raise
        except RequestHttpError as e:
            raise RequestHttpError(
                e.status_code,
                self._get_error_message(e.response),
                e.response,
                api_error_code=self._parse_json_object(e.response).get('code'),
            ) from e

    @staticmethod
    def _parse_json_object(response: Response) -> dict:
        try:
            body = response.json()
        except ValueError:
            return {}
        return body if isinstance(body, dict) else {}

    @classmethod
    def _parse_sbom_id(cls, response: Response) -> str | None:
        return cls._parse_json_object(response).get('id') or None

    @classmethod
    def _get_error_message(cls, response: Response) -> str:
        problem = cls._parse_json_object(response)
        if problem.get('detail'):
            code = problem.get('code')
            return f'{problem["detail"]} (code: {code})' if code else problem['detail']

        invalid_fields = problem.get('errors')
        if isinstance(invalid_fields, dict) and invalid_fields:
            return '; '.join(f'{field}: {error}' for field, errors in invalid_fields.items() for error in errors)

        return response.text

    def get_owners_user_ids(self, owners: list[str]) -> list[str]:
        return [self._get_user_id_by_email(owner) for owner in owners]

    def _get_user_id_by_email(self, email: str) -> str:
        request_args = {'url_path': self.GET_USER_ID_REQUEST_PATH, 'params': {'email': email}}

        response = self.client.get(**request_args)
        member_details = self.parse_requested_member_details_response(response)

        if not member_details.items:
            raise Exception(  # noqa: TRY002
                f"Failed to find user with email '{email}'. Verify this email is registered to Cycode platform"
            )
        return member_details.items.pop(0).external_id

    @staticmethod
    def parse_requested_member_details_response(response: Response) -> models.MemberDetails:
        return models.RequestedMemberDetailsResultSchema().load(response.json())
