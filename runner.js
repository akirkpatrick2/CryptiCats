// ============================================================
// CryptiCats - runs my Python code in the browser
// ============================================================
//
// The "Try it" boxes do not use a server. Pyodide is Python
// compiled to WebAssembly, so the browser itself runs Python.
// This file:
//   1. loads Pyodide from a CDN (only once per page),
//   2. downloads functions.py from this website and imports it,
//   3. runs the little Python script that belongs to a button,
//      with the values from the input fields,
//   4. shows the source code of my functions ("My Python Code").

// Newest version first. If it can not be loaded we try the older one.
var PYODIDE_URLS = [
    "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/",
    "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/"
];

var pythonPromise = null;
var sourcePromise = null;

// This Python code runs around the script of every button. It makes
// all my functions available, puts the input fields into a dictionary
// called inputs, and catches everything that gets printed. A script can
// also put values into new_inputs to change input fields (for example
// Encrypt puts the ciphertext into the text box, so Decrypt can undo it).
var WRAPPER = [
    "import json, io, contextlib, textwrap",
    "import functions",
    "_namespace = dict(vars(functions))",
    "_namespace['inputs'] = json.loads(INPUTS_JSON)",
    "_namespace['new_inputs'] = {}",
    "_buffer = io.StringIO()",
    "try:",
    "    with contextlib.redirect_stdout(_buffer):",
    "        exec(textwrap.dedent(SNIPPET), _namespace)",
    "except ValueError as _error:",
    "    _buffer.write('\\nOne of the inputs did not work: ' + str(_error))",
    "except Exception as _error:",
    "    _buffer.write('\\nError: ' + type(_error).__name__ + ': ' + str(_error))",
    "json.dumps({'output': _buffer.getvalue(), 'fields': _namespace.get('new_inputs', {})})"
].join("\n");


function setStatus(text, state) {
    var status = document.getElementById("python-status");

    if (status) {
        status.textContent = text;
        status.setAttribute("data-state", state);
    }
}


function loadScript(src) {
    return new Promise(function (resolve, reject) {
        var script = document.createElement("script");
        script.src = src;
        script.onload = resolve;
        script.onerror = function () {
            reject(new Error("Could not load " + src));
        };
        document.head.appendChild(script);
    });
}


// The text of functions.py (fetched once)
function getSource() {
    if (sourcePromise === null) {
        sourcePromise = fetch("functions.py").then(function (response) {
            if (!response.ok) {
                throw new Error("functions.py could not be loaded (HTTP " + response.status + ")");
            }
            return response.text();
        });
    }

    return sourcePromise;
}


async function startPython() {
    var source = await getSource();
    var lastError = null;

    for (var i = 0; i < PYODIDE_URLS.length; i++) {
        try {
            await loadScript(PYODIDE_URLS[i] + "pyodide.js");

            var pyodide = await loadPyodide({ indexURL: PYODIDE_URLS[i] });

            // put functions.py into Pyodide's file system and import it
            pyodide.FS.writeFile("functions.py", source);
            await pyodide.runPythonAsync("import os, sys\nsys.path.insert(0, os.getcwd())\nimport functions");

            return pyodide;
        } catch (error) {
            lastError = error;
        }
    }

    throw lastError;
}


function getPython() {
    if (pythonPromise === null) {
        setStatus("Loading Python...", "loading");

        pythonPromise = startPython().then(function (pyodide) {
            setStatus("Python ready", "ready");
            return pyodide;
        }, function (error) {
            setStatus("Python failed to load", "failed");
            console.error(error);
            throw error;
        });
    }

    return pythonPromise;
}


// Briefly highlights a field that got a new value
function markUpdated(field) {
    field.classList.add("updated");
    setTimeout(function () {
        field.classList.remove("updated");
    }, 1500);
}


// Reads all input fields of a "Try it" box into an object
function readInputs(lab) {
    var inputs = {};
    var fields = lab.querySelectorAll("input[name], textarea[name], select[name]");

    for (var i = 0; i < fields.length; i++) {
        inputs[fields[i].name] = fields[i].value;
    }

    return inputs;
}


async function runAction(lab, button) {
    var action = button.getAttribute("data-action");
    var script = lab.querySelector('script[type="text/python"][data-action="' + action + '"]');
    var output = lab.querySelector(".output");
    var buttons = lab.querySelectorAll(".lab-buttons button");

    for (var i = 0; i < buttons.length; i++) {
        buttons[i].disabled = true;
    }

    output.classList.add("waiting");
    output.textContent = "Running...";

    try {
        var pyodide = await getPython();

        // give the browser a moment to show "Running..." before Python
        // starts (Python blocks the page while it is working)
        await new Promise(function (resolve) { setTimeout(resolve, 30); });

        pyodide.globals.set("INPUTS_JSON", JSON.stringify(readInputs(lab)));
        pyodide.globals.set("SNIPPET", script.textContent);

        var result = JSON.parse(await pyodide.runPythonAsync(WRAPPER));

        output.textContent = result.output || "(nothing was printed)";

        // fields that the Python script changed
        for (var name in result.fields) {
            var field = lab.querySelector('[name="' + name + '"]');

            if (field) {
                field.value = result.fields[name];
                markUpdated(field);
            }
        }
    } catch (error) {
        output.textContent =
            "Python could not be loaded in this browser, so the code can not run here.\n" +
            "Check the internet connection and reload the page, or download the code\n" +
            "from the home page and run test.py on your own computer.\n\n(" + error.message + ")";
    }

    output.classList.remove("waiting");

    for (var j = 0; j < buttons.length; j++) {
        buttons[j].disabled = false;
    }
}


// Finds one function (or a constant like SDES_S1) in functions.py.
// It also takes the comment block right above a function, because
// that is where I explain what the function does.
function extractFromSource(source, name) {
    var lines = source.split("\n");
    var start = -1;
    var isFunction = false;

    for (var i = 0; i < lines.length; i++) {
        if (lines[i].indexOf("def " + name + "(") === 0) {
            start = i;
            isFunction = true;
            break;
        }
        if (lines[i].indexOf(name + " = ") === 0) {
            start = i;
            break;
        }
    }

    if (start === -1) {
        return "# " + name + " was not found in functions.py";
    }

    var end = start + 1;

    if (isFunction) {
        // the function ends at the next line that is not indented
        while (end < lines.length && (lines[end].trim() === "" || /^[ \t]/.test(lines[end]))) {
            end++;
        }
    } else {
        // a constant ends at the next empty line
        while (end < lines.length && lines[end].trim() !== "") {
            end++;
        }
    }

    while (end > start + 1 && lines[end - 1].trim() === "") {
        end--;
    }

    // comment block above the function (but not the section banners)
    var top = start;
    var k = start - 1;

    while (k >= 0 && lines[k].trim() === "") {
        k--;
    }

    function isComment(line) {
        return line.indexOf("#") === 0 && line.indexOf("# ---") !== 0 && line.indexOf("# ===") !== 0;
    }

    if (k >= 0 && isComment(lines[k])) {
        while (k >= 0 && isComment(lines[k])) {
            k--;
        }
        top = k + 1;
    }

    return lines.slice(top, end).join("\n");
}


// What kind of code is this? Constants like SDES_S1 are written in
// capital letters, and every helper function in functions.py has
// "HELPER FUNCTION" in the comment above it.
function codeKind(name, code) {
    if (name === name.toUpperCase()) {
        return "constant";
    }

    if (code.indexOf("HELPER FUNCTION") !== -1) {
        return "helper function";
    }

    return "main function";
}


// Makes one box that opens and closes, with the function name and a label
function makeCodeBox(name, code, kind) {
    var details = document.createElement("details");
    details.className = "code-fn";

    var summary = document.createElement("summary");

    var title = document.createElement("code");
    title.textContent = name;

    var tag = document.createElement("span");
    tag.className = "tag " + kind.split(" ")[0];
    tag.textContent = kind;

    summary.appendChild(title);
    summary.appendChild(tag);
    details.appendChild(summary);

    var pre = document.createElement("pre");
    var codeElement = document.createElement("code");
    codeElement.className = "language-python";
    codeElement.textContent = code;
    pre.appendChild(codeElement);
    details.appendChild(pre);

    if (window.hljs) {
        window.hljs.highlightElement(codeElement);
    }

    return details;
}


// Fills a "My Python Code" box: one box per function, main functions
// first, then the helper functions, then the constants.
function showSource(box) {
    var names = box.getAttribute("data-functions").split(",");

    getSource().then(function (source) {
        var groups = { "main function": [], "helper function": [], "constant": [] };

        for (var i = 0; i < names.length; i++) {
            var name = names[i].trim();
            var code = extractFromSource(source, name);
            var kind = codeKind(name, code);

            groups[kind].push(makeCodeBox(name, code, kind));
        }

        box.innerHTML = "";

        var order = ["main function", "helper function", "constant"];

        for (var k = 0; k < order.length; k++) {
            var list = groups[order[k]];

            for (var j = 0; j < list.length; j++) {
                box.appendChild(list[j]);
            }
        }
    }, function (error) {
        box.innerHTML = "";

        var message = document.createElement("p");
        message.textContent =
            "The code could not be loaded (" + error.message + "). " +
            "If you opened this page straight from a file, the browser blocks this. " +
            "Run website.py instead (see the README).";
        box.appendChild(message);
    });
}


// Builds the "On this page" list from the h2 headings
function buildContents() {
    var list = document.getElementById("toc");

    if (!list) {
        return;
    }

    var headings = document.querySelectorAll("main h2[id]");

    for (var i = 0; i < headings.length; i++) {
        var item = document.createElement("li");
        var link = document.createElement("a");
        link.href = "#" + headings[i].id;
        link.innerHTML = headings[i].innerHTML;  // keeps things like the 8 in GF(2^8) small and raised
        item.appendChild(link);
        list.appendChild(item);
    }
}


document.addEventListener("DOMContentLoaded", function () {
    buildContents();

    var labs = document.querySelectorAll(".lab");

    for (var i = 0; i < labs.length; i++) {
        (function (lab) {
            var buttons = lab.querySelectorAll(".lab-buttons button");

            for (var j = 0; j < buttons.length; j++) {
                (function (button) {
                    button.addEventListener("click", function () {
                        runAction(lab, button);
                    });
                })(buttons[j]);
            }

            // pressing Enter in a one-line field runs the first button
            var form = lab.querySelector("form");

            form.addEventListener("submit", function (event) {
                event.preventDefault();
            });

            var oneLineFields = lab.querySelectorAll("input");

            for (var f = 0; f < oneLineFields.length; f++) {
                oneLineFields[f].addEventListener("keydown", function (event) {
                    if (event.key === "Enter") {
                        event.preventDefault();
                        if (buttons.length > 0 && !buttons[0].disabled) {
                            runAction(lab, buttons[0]);
                        }
                    }
                });
            }
        })(labs[i]);
    }

    // fill every "My Python Code" box with the functions from functions.py
    var sources = document.querySelectorAll(".source[data-functions]");

    for (var s = 0; s < sources.length; s++) {
        showSource(sources[s]);
    }

    // start loading Python right away so the buttons are ready
    if (labs.length > 0) {
        getPython().catch(function () {});
    }
});
