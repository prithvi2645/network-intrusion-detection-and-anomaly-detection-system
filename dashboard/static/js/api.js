// Thin wrapper around fetch for the read-only JSON API.
window.IDS = window.IDS || {};
IDS.api = {
  async get(path, params) {
    const q = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v !== "" && v !== null && v !== undefined) q.set(k, v);
    });
    const url = path + (q.toString() ? "?" + q.toString() : "");
    const res = await fetch(url, { headers: { Accept: "application/json" }, cache: "no-store" });
    if (!res.ok) throw new Error("The server answered " + res.status);
    return res.json();
  },
  async post(path, action, body) {
    const headers = { Accept: "application/json", "X-IDS-Action": action };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const res = await fetch(path, { method: "POST", headers, body: body === undefined ? undefined : JSON.stringify(body), cache: "no-store" });
    if (!res.ok) throw new Error("The server answered " + res.status);
    return res.json();
  },
};
