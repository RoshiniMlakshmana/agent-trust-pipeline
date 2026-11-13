// Pretty-print a JSON file with two-space indentation.
const fs = require("fs");

function pretty(text) {
  return JSON.stringify(JSON.parse(text), null, 2);
}

if (require.main === module) {
  console.log(pretty(fs.readFileSync(process.argv[2], "utf8")));
}

module.exports = { pretty };
