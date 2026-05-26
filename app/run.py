import os

from enterprise_ai_gateway import create_app


app = create_app()


if __name__ == "__main__":
    host = os.getenv("GATEWAY_HOST", "127.0.0.1")
    port = int(os.getenv("GATEWAY_PORT", "5000"))
    debug = os.getenv("GATEWAY_DEBUG", "true").lower() == "true"
    app.run(host=host, port=port, debug=debug)
