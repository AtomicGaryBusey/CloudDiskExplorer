const RIGHT_TO_LEFT = /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]|[\ud802\ud803\ud83a\ud83b]/;

/** A path, or a text that can hold one. Two folders with names in Hebrew or Arabic letters would be drawn in the reverse order, as a slash between them takes
 *  their direction: each name is isolated from the next, and keeps its extension on the right. The text itself, and what is copied from it, stays the same. */
export function PathText({ path }: { path: string }) {
  if (!RIGHT_TO_LEFT.test(path)) return <>{path}</>;
  return <>{path.split(/([/\\])/).map((part, i) => (i % 2 ? part : <bdi key={i} dir="ltr">{part}</bdi>))}</>;
}
