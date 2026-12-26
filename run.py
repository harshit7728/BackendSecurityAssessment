from app import create_app

app = create_app()

if __name__ == "__main__":
    # Bind to loopback only. Do not expose the assessment engine to a network.
    app.run(host="127.0.0.1", port=5000, debug=False)
