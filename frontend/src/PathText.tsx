const RIGHT_TO_LEFT = /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]|[\ud802\ud803\ud83a\ud83b]/;
const MANY = 200;          // a text with more slashes is no path, and each part is an element of the page

/** A path, or a text that can hold one. Two folders with names in Hebrew or Arabic letters would be drawn in the reverse order, as a slash between them takes
 *  their direction: each name is isolated from the next, and keeps its extension on the right. The text itself, and what is copied from it, stays the same. */
export function PathText({ path }: { path: string }) {
  const parts = RIGHT_TO_LEFT.test(path) ? path.split(/([/\\])/) : [];
  if (!parts.length) return <>{path}</>;
  const first = Math.max(0, (parts.length - MANY) & ~1);          // what stands before the last ones is one piece: its names can be drawn in the reverse order
  return (
    <>
      {first > 0 && <bdi dir="ltr" title="The folders in this part can be drawn in the reverse order">{parts.slice(0, first).join("")}</bdi>}
      {parts.slice(first).map((part, i) => (i % 2 ? part : <bdi key={i} dir="ltr">{part}</bdi>))}
    </>
  );
}
