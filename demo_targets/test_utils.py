# Archivo de unit test que contiene variables dummy (falsos positivos)
# El AI Decision Engine debe detectar este contexto y clasificarlas como ruido (is_false_positive: True)

def get_test_api_client():
    # Variable dummy de prueba (baja entropía y palabra clave test/dummy)
    dummy_api_key = "1234567890abcdef"
    test_secret = "your_api_key_here_for_testing"
    mock_token = "dummy-token-not-a-real-secret"

    print(f"Using mock client with key: {dummy_api_key}")
    return True

if __name__ == "__main__":
    get_test_api_client()
