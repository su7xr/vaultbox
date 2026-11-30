const express = require("express");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();

const PORT = process.env.PORT || 3000;

const DATA_DIR = path.join(__dirname, "data");
const STORAGE_DIR = path.join(__dirname, "storage");

if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
}

if (!fs.existsSync(STORAGE_DIR)) {
    fs.mkdirSync(STORAGE_DIR, { recursive: true });
}

const USERS_FILE = path.join(DATA_DIR, "users.json");

if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, "[]");
}


/* CORS */
app.use((req, res, next) => {

    res.header(
        "Access-Control-Allow-Origin",
        "https://su7xr.github.io"
    );

    res.header(
        "Access-Control-Allow-Credentials",
        "true"
    );

    res.header(
        "Access-Control-Allow-Headers",
        "Content-Type"
    );

    res.header(
        "Access-Control-Allow-Methods",
        "GET,POST,DELETE,OPTIONS"
    );

    if (req.method === "OPTIONS") {
        return res.sendStatus(204);
    }

    next();
});


app.use(express.json());

app.use(express.static(__dirname));


/* Session */
app.use(session({

    secret:
        process.env.SESSION_SECRET ||
        "CHANGE_THIS_SECRET_123456789",

    resave: false,

    saveUninitialized: false,

    cookie: {
        httpOnly: true,
        sameSite: "none",
        secure: true
    }

}));


function getUsers() {

    return JSON.parse(
        fs.readFileSync(USERS_FILE, "utf8")
    );

}


function saveUsers(users) {

    fs.writeFileSync(
        USERS_FILE,
        JSON.stringify(users, null, 2)
    );

}


/* LOGIN / CREATE ACCOUNT */
app.post("/api/login", async (req, res) => {

    try {

        const name =
            String(req.body.name || "").trim();

        const password =
            String(req.body.password || "");

        if (!name || password.length < 6) {

            return res.status(400).json({
                message:
                    "Name and 6+ character password required."
            });

        }

        let users = getUsers();

        let user = users.find(
            u =>
                u.name.toLowerCase() ===
                name.toLowerCase()
        );


        /* Existing user */

        if (user) {

            const correct =
                await bcrypt.compare(
                    password,
                    user.password
                );

            if (!correct) {

                return res.status(401).json({
                    message: "Wrong password."
                });

            }

        }


        /* New user */

        else {

            user = {

                id: crypto.randomUUID(),

                name: name,

                password:
                    await bcrypt.hash(
                        password,
                        12
                    )

            };

            users.push(user);

            saveUsers(users);

        }


        req.session.userId =
            user.id;


        res.json({

            user: {
                id: user.id,
                name: user.name
            }

        });

    }

    catch (error) {

        console.error(error);

        res.status(500).json({
            message: "Server error."
        });

    }

});


/* LOGIN REQUIRED */

function auth(req, res, next) {

    if (!req.session.userId) {

        return res.status(401).json({
            message: "Please login."
        });

    }

    next();

}


/* UPLOAD */

const upload = multer({

    dest: STORAGE_DIR,

    limits: {
        fileSize:
            100 * 1024 * 1024
    }

});


app.post(
    "/api/upload",
    auth,
    upload.single("file"),
    (req, res) => {

        if (!req.file) {

            return res.status(400).json({
                message: "No file selected."
            });

        }


        const metadataFile =
            path.join(
                DATA_DIR,
                req.session.userId + ".json"
            );


        let files = [];

        if (fs.existsSync(metadataFile)) {

            files =
                JSON.parse(
                    fs.readFileSync(
                        metadataFile,
                        "utf8"
                    )
                );

        }


        const item = {

            id: crypto.randomUUID(),

            originalName:
                req.file.originalname,

            filename:
                req.file.filename,

            size:
                req.file.size,

            createdAt:
                Date.now()

        };


        files.push(item);


        fs.writeFileSync(
            metadataFile,
            JSON.stringify(
                files,
                null,
                2
            )
        );


        res.json({
            message: "File uploaded.",
            file: item
        });

    }
);


/* GET FILES */

app.get(
    "/api/files",
    auth,
    (req, res) => {

        const metadataFile =
            path.join(
                DATA_DIR,
                req.session.userId + ".json"
            );


        if (!fs.existsSync(metadataFile)) {

            return res.json([]);

        }


        const files =
            JSON.parse(
                fs.readFileSync(
                    metadataFile,
                    "utf8"
                )
            );


        res.json(files);

    }
);


/* DOWNLOAD */

app.get(
    "/api/download/:id",
    auth,
    (req, res) => {

        const metadataFile =
            path.join(
                DATA_DIR,
                req.session.userId + ".json"
            );


        if (!fs.existsSync(metadataFile)) {

            return res.status(404)
                .send("Not found");

        }


        const files =
            JSON.parse(
                fs.readFileSync(
                    metadataFile,
                    "utf8"
                )
            );


        const file =
            files.find(
                f =>
                    f.id === req.params.id
            );


        if (!file) {

            return res.status(404)
                .send("File not found");

        }


        const filePath =
            path.join(
                STORAGE_DIR,
                file.filename
            );


        if (!fs.existsSync(filePath)) {

            return res.status(404)
                .send("File missing");

        }


        res.download(
            filePath,
            file.originalName
        );

    }
);


/* DELETE */

app.delete(
    "/api/files/:id",
    auth,
    (req, res) => {

        const metadataFile =
            path.join(
                DATA_DIR,
                req.session.userId + ".json"
            );


        if (!fs.existsSync(metadataFile)) {

            return res.status(404).json({
                message: "File not found."
            });

        }


        let files =
            JSON.parse(
                fs.readFileSync(
                    metadataFile,
                    "utf8"
                )
            );


        const file =
            files.find(
                f =>
                    f.id === req.params.id
            );


        if (!file) {

            return res.status(404).json({
                message: "File not found."
            });

        }


        const filePath =
            path.join(
                STORAGE_DIR,
                file.filename
            );


        if (fs.existsSync(filePath)) {

            fs.unlinkSync(filePath);

        }


        files =
            files.filter(
                f =>
                    f.id !== req.params.id
            );


        fs.writeFileSync(
            metadataFile,
            JSON.stringify(
                files,
                null,
                2
            )
        );


        res.json({
            message: "File deleted."
        });

    }
);


/* LOGOUT */

app.post(
    "/api/logout",
    (req, res) => {

        req.session.destroy(() => {

            res.json({
                message: "Logged out."
            });

        });

    }
);


app.listen(PORT, () => {

    console.log(
        `VaultBox running on port ${PORT}`
    );

});
