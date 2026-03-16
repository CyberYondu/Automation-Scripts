from flask import Flask, request
import os
from datetime import datetime

app = Flask(__name__)

SAVE_FOLDER = "received_reports"

if not os.path.exists(SAVE_FOLDER):
    os.makedirs(SAVE_FOLDER)


@app.route("/report", methods=["POST"])
def receive_report():

    file = request.files['file']

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    filename = f"report_{timestamp}.json"

    filepath = os.path.join(SAVE_FOLDER, filename)

    file.save(filepath)

    print("Report received:", filepath)

    return "Report stored successfully"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)