// Docusaurus and html-webpack-plugin ask html-minifier-terser to make each built page smaller. Every release of it, up to 8.0.0, has
// advisories with no fix (GHSA-w94h-pxwq-2r67 and seven more, 2026-12-30), so the pages are left as React wrote them: a little larger,
// and the web server compresses them. Delete this folder and its override once a fixed release is out.
"use strict";

exports.minify = async (html) => html;
