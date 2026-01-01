import hashlib
from PIL import Image
import os

# We do NOT modify image pixels (avoids corruption issues)
# We derive a hash from image content itself

def image_hash(image_path):
    with open(image_path, "rb") as f:
        data = f.read()
    return hashlib.sha256(data).hexdigest()

def embed_password(image_path):
    """
    Stores only the image hash.
    Image itself is NOT modified.
    """
    if not os.path.exists(image_path):
        raise FileNotFoundError("Image not found")

    return image_hash(image_path)

def verify_image_password(selected_image, original_image):
    """
    Compares hash of selected image with original image
    """
    if not os.path.exists(selected_image) or not os.path.exists(original_image):
        return False

    return image_hash(selected_image) == image_hash(original_image)
