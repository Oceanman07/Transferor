from .elements import ENCRYPTED_LOGIN_DATA_KEYS_NUM, ENCRYPTED_LOGIN_DATA_SERIALIZED_BY_PICKLE_LENGTH, ENCRYPTED_LOGIN_DATA_SERIALIZED_BY_JSON_LENGTH


class SecureFilter:
    @staticmethod
    def is_valid_login_data(encrypted_login_data):
        return all(key in encrypted_login_data for key in ('auth_token', 'symmetric_key')) \
            and len(encrypted_login_data) == ENCRYPTED_LOGIN_DATA_KEYS_NUM

    @staticmethod
    def is_valid_encrypted_login_data_length(length):
        return length in (ENCRYPTED_LOGIN_DATA_SERIALIZED_BY_PICKLE_LENGTH, ENCRYPTED_LOGIN_DATA_SERIALIZED_BY_JSON_LENGTH)

