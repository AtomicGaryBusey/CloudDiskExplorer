// domutils 4.1.2, for packages written for domutils 2 and 3: those also passed on these names of domhandler's.
// Versions up to 4.0.2 have advisories (GHSA-42h4-gpjh-8xhf and four more) and no fixed 2.x or 3.x. Delete this folder,
// the dependency and the override in ../../package.json once cheerio and css-select's users take domutils 4.1.
const { isTag, isCDATA, isText, isComment, isDocument, hasChildren } = require("domhandler");

module.exports = { ...require("domutils-fixed"), isTag, isCDATA, isText, isComment, isDocument, hasChildren };
