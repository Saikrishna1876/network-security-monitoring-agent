const interfaceName = "eth0"; // Replace with your actual interface name

// Use TShark's EK (Elastic) output which is newline-delimited JSON per packet
const tsharkArgs = [
  "-i",
  interfaceName,
  "-l",
  "-T",
  "ek",
  "-e",
  "ip.src",
  "-e",
  "ip.dst",
  "-e",
  "frame.protocols",
];

// Spawn TShark with expanded args so Bun receives each flag as a separate arg
const tsharkLive = Bun.spawn(["tshark", ...tsharkArgs]);

// Buffer remainder in case a chunk splits a JSON line
let remainder = "";
const textDecoder = new TextDecoder();

// Read stdout using the ReadableStream default reader (works in Bun)
(async () => {
  const stdout = tsharkLive.stdout;
  if (!stdout) {
    console.error("No stdout available from TShark process");
    return;
  }

  const reader = (stdout as ReadableStream<Uint8Array>).getReader();
  try {
    let count = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      const chunk = textDecoder.decode(value);
      const lines = (remainder + chunk).split("\n");
      remainder = lines.pop() || ""; // last may be partial

      for (const line of lines) {
        if (!line.trim()) continue;

        try {
          const packet = JSON.parse(line);
          const layers = packet?._source?.layers ?? packet?.layers ?? {};
          const srcIp = Array.isArray(layers?.["ip_src"])
            ? layers["ip_src"][0]
            : layers["ip_src"];
          const dstIp = Array.isArray(layers?.["ip_dst"])
            ? layers["ip_dst"][0]
            : layers["ip_dst"];
          const protocols = Array.isArray(layers?.["frame_protocols"])
            ? layers["frame_protocols"][0]
            : layers["frame_protocols"];
          if (srcIp || dstIp || protocols) {
            console.log(
              `${count} => Packet: ${srcIp || "-"} -> ${
                dstIp || "-"
              } Protocols: ${protocols || "-"}`
            );
          }
        } catch (e) {
          console.error("Error parsing JSON packet:", e);
        }
        count++;
      }
    }
  } catch (e) {
    console.error("Error reading TShark stdout:", e);
  } finally {
    try {
      reader.releaseLock?.();
    } catch {}
  }
})();

// Read stderr similarly (if available)
(async () => {
  const stderr = tsharkLive.stderr;
  if (!stderr) return;
  const reader = (stderr as ReadableStream<Uint8Array>).getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      console.error(`TShark stderr: ${textDecoder.decode(value)}`);
    }
  } catch (e) {
    console.error("Error reading TShark stderr:", e);
  } finally {
    try {
      reader.releaseLock?.();
    } catch {}
  }
})();

// Stop capture after 60 seconds
setTimeout(() => {
  try {
    tsharkLive.kill();
  } catch (e) {
    console.error("Failed to kill TShark process:", e);
  }
  console.log("TShark capture stopped.");
}, 60000);
