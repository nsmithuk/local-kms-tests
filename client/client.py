import requests
import json
import time
from requests_aws4auth import AWS4Auth


class KmsClient:
    """
    Simple KMS Client that allows the same request to easily be sent to either Local KMS, or AWS KMS.
    """

    def __init__(self,
                 kms_url,
                 aws_access_key=None,
                 aws_secret_access_key=None,
                 aws_session_token=None,
                 real_kms=False,
                 region='eu-west-2'):

        self.auth = None
        self.kms_url = kms_url
        self.real_kms = real_kms

        if real_kms is True:
            aws_kms_hostname = 'kms.%s.amazonaws.com' % region
            self.kms_url = 'https://%s/' % aws_kms_hostname
            self.auth = AWS4Auth(
                aws_access_key,
                aws_secret_access_key,
                region,
                'kms',
                session_token=aws_session_token,
            )

    def is_real_kms(self) -> bool:
        return self.real_kms

    def post(self, handler, payload=None, *, raw_body=None):

        # If we're using real KMS we need to Throttle requests.
        if self.real_kms:
            time.sleep(1)

        # Allow malformed JSON and other raw wire-format requests in contract tests.
        if raw_body is not None and payload is not None:
            raise ValueError("Supply either a JSON payload or a raw body, not both")

        if payload is None:
            # AWS always expects a payload, even if it's empty
            payload = {}

        response = requests.post(
            self.kms_url,
            auth=self.auth,
            headers={
                'X-Amz-Target': 'TrentService.%s' % handler,
                'Content-Type': 'application/x-amz-json-1.1'
            },
            **({"data": raw_body} if raw_body is not None else {"json": payload}),
        )

        try:
            content = json.loads(response.content)
        except ValueError:
            content = response.content

        if response.status_code != 200:
            print(content)

        return response.status_code, content
