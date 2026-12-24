export function hasNetworkDenial(logs, target, started) {
  return logs.split("\n").some(line => {
    const timestamp = line.match(/^\[(\d+(?:\.\d+)?)\]/);
    return timestamp && Number(timestamp[1]) >= started &&
      line.includes("NET:OPEN") && line.includes("DENIED") &&
      line.includes(`${target}:443`) && line.includes("transparent_tcp_policy_denied");
  });
}
