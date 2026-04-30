from flask import Flask, render_template, request
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import binascii

app = Flask(__name__)
app.secret_key = 'rsa_demo_secret_key_2024'

# Generate RSA keys (2048-bit)
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
public_key = private_key.public_key()

# Encrypt function
def encrypt_message(message):
    if not message or not message.strip():
        raise ValueError("Message cannot be empty")

    ciphertext = public_key.encrypt(
        message.encode('utf-8'),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return binascii.hexlify(ciphertext).decode('utf-8')

# Decrypt function
def decrypt_message(ciphertext_hex):
    ciphertext = binascii.unhexlify(ciphertext_hex)

    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return plaintext.decode('utf-8')

# Extract keys for display
def get_keys():
    pub = public_key.public_numbers()
    priv = private_key.private_numbers()

    return {
        "e": pub.e,
        "n": str(pub.n)[:200] + "...",  # shorten large number
        "d": str(priv.d)[:200] + "..."
    }

@app.route('/', methods=['GET', 'POST'])
def index():
    encrypted = None
    decrypted = None
    error = None

    keys = get_keys()

    if request.method == 'POST':
        try:
            message = request.form.get('message', '').strip()

            if not message:
                error = "❌ Please enter a message!"
            else:
                encrypted = encrypt_message(message)
                decrypted = decrypt_message(encrypted)

        except Exception as e:
            error = f"❌ {str(e)}"

    return render_template(
        'index.html',
        encrypted=encrypted,
        decrypted=decrypted,
        error=error,
        keys=keys
    )

if __name__ == '__main__':
    app.run(debug=True)