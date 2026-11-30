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

if (!fs.existsSync(DATA_DIR))
    fs.mkdirSync(DATA_DIR);

if (!fs.existsSync(STORAGE_DIR))
    fs.mkdirSync(STORAGE_DIR);


/* Simple JSON database */
const USERS_FILE =
    path.join(DATA_DIR, "users.json");

if (!fs.existsSync(USERS_FILE))
    fs.writeFileSync(USERS_FILE, "[]");


function getUsers(){

    return JSON.parse(
        fs.readFileSync(USERS_FILE, "utf8")
    );

}


function saveUsers(users){

    fs.writeFileSync(
        USERS_FILE,
        JSON.stringify(users,null,2)
    );

}


/* Express */
app.use(express.json());

app.use(express.static(__dirname));


/* Sessions */
app.use(session({

    secret:
        process.env.SESSION_SECRET ||
        "CHANGE_THIS_SECRET_IN_PRODUCTION",

    resave:false,

    saveUninitialized:false,

    cookie:{
        httpOnly:true,
        sameSite:"lax",
        secure:false
    }

}));


/* File upload */
const upload = multer({

    dest: STORAGE_DIR,

    limits:{
        fileSize: 100 * 1024 * 1024
    }

});


/*
Create account / Login
*/
app.post("/api/login", async (req,res)=>{

    try{

        const name =
            String(req.body.name || "").trim();

        const password =
            String(req.body.password || "");

        if(!name || password.length < 6){

            return res.status(400).json({
                message:
                    "Name and 6+ character password required."
            });

        }

        let users = getUsers();

        let user =
            users.find(
                u =>
                    u.name.toLowerCase() ===
                    name.toLowerCase()
            );


        /*
        Existing user
        */
        if(user){

            const correct =
                await bcrypt.compare(
                    password,
                    user.password
                );

            if(!correct){

                return res.status(401).json({
                    message:
                        "Wrong password."
                });

            }

        }

        /*
        New user
        */
        else{

            user = {

                id:
                    crypto.randomUUID(),

                name,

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

            user:{
                id:user.id,
                name:user.name
            }

        });

    }catch(error){

        console.error(error);

        res.status(500).json({
            message:"Server error."
        });

    }

});


/*
Require login
*/
function auth(req,res,next){

    if(!req.session.userId){

        return res.status(401).json({
            message:"Please login."
        });

    }

    next();

}


/*
Upload
*/
app.post(
    "/api/upload",
    auth,
    upload.single("file"),
    (req,res)=>{

        if(!req.file){

            return res.status(400).json({
                message:"No file selected."
            });

        }


        const metadataFile =
            path.join(
                DATA_DIR,
                req.session.userId + ".json"
            );


        let files = [];

        if(fs.existsSync(metadataFile)){

            files =
                JSON.parse(
                    fs.readFileSync(
                        metadataFile,
                        "utf8"
                    )
                );

        }


        const item = {

            id:
                crypto.randomUUID(),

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
            JSON.stringify(files,null,2)
        );


        res.json({
            message:"File uploaded.",
            file:item
        });

    }
);


/*
Get user's files
*/
app.get(
    "/api/files",
    auth,
    (req,res)=>{

        const metadataFile =
            path.join(
                DATA_DIR,
                req.session.userId + ".json"
            );


        if(!fs.existsSync(metadataFile)){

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


/*
Download
*/
app.get(
    "/api/download/:id",
    auth,
    (req,res)=>{

        const metadataFile =
            path.join(
                DATA_DIR,
                req.session.userId + ".json"
            );


        if(!fs.existsSync(metadataFile))
            return res.status(404).send("Not found");


        const files =
            JSON.parse(
                fs.readFileSync(
                    metadataFile,
                    "utf8"
                )
            );


        const file =
            files.find(
                f => f.id === req.params.id
            );


        if(!file)
            return res.status(404).send("File not found");


        const filePath =
            path.join(
                STORAGE_DIR,
                file.filename
            );


        if(!fs.existsSync(filePath))
            return res.status(404).send("File missing");


        res.download(
            filePath,
            file.originalName
        );

    }
);


/*
Delete
*/
app.delete(
    "/api/files/:id",
    auth,
    (req,res)=>{

        const metadataFile =
            path.join(
                DATA_DIR,
                req.session.userId + ".json"
            );


        if(!fs.existsSync(metadataFile))
            return res.status(404).json({
                message:"File not found."
            });


        let files =
            JSON.parse(
                fs.readFileSync(
                    metadataFile,
                    "utf8"
                )
            );


        const file =
            files.find(
                f => f.id === req.params.id
            );


        if(!file){

            return res.status(404).json({
                message:"File not found."
            });

        }


        const filePath =
            path.join(
                STORAGE_DIR,
                file.filename
            );


        if(fs.existsSync(filePath))
            fs.unlinkSync(filePath);


        files =
            files.filter(
                f => f.id !== req.params.id
            );


        fs.writeFileSync(
            metadataFile,
            JSON.stringify(files,null,2)
        );


        res.json({
            message:"File deleted."
        });

    }
);


/*
Logout
*/
app.post(
    "/api/logout",
    (req,res)=>{

        req.session.destroy(()=>{
            res.json({
                message:"Logged out."
            });
        });

    }
);


app.listen(PORT,()=>{

    console.log(
        `VaultBox running on http://localhost:${PORT}`
    );

});
