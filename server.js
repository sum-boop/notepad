import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
const indexFile = path.join(__dirname, "index.html");

app.disable("x-powered-by");

app.get(["/", "/index.html"], (_req, res) => {
  res.sendFile(indexFile);
});

app.use((req, res) => {
  if (req.method === "GET" || req.method === "HEAD") {
    return res.sendFile(indexFile);
  }
  res.status(404).end();
});

app.listen(PORT, HOST, () => {
  console.log(`SyncPad server listening on http://${HOST}:${PORT}`);
});
