import os

from flask import Flask
from flask import abort
from flask import send_from_directory


# The pages of the website (index.html, affine.html, ...) are normal
# HTML files. The "Try It Yourself!" boxes run my functions.py in the
# browser with Pyodide, so the pages do not need a Python server, and
# that is why they also work on GitHub Pages.
#
# This Flask app is only for looking at the website on own computer:

FOLDER = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)


@app.route("/")
def home():
    return send_from_directory(FOLDER, "index.html")


@app.route("/<path:filename>")
def page(filename):
    # /affine works the same as /affine.html, like my old routes
    if os.path.exists(os.path.join(FOLDER, filename + ".html")):
        filename = filename + ".html"

    if not os.path.isfile(os.path.join(FOLDER, filename)):
        abort(404)

    return send_from_directory(FOLDER, filename)


if __name__ == "__main__":
    app.run(debug=True)
