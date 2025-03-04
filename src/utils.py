import os

def convert_bytes(size):
    for i in ["bytes", "KB", "MB", "GB"]:
        if size < 1024:
            return f'{size} {i}'
        size = size // 1024

def get_path_name(path):
    return os.path.basename(path)

def read_file(path, mode='rb'):
    with open(path, mode) as f:
        return f.read()

def write_file(path, data, mode='wb'):
    with open(path, mode) as f:
        f.write(data)
