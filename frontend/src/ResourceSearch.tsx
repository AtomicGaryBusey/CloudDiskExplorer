// The search box above a cloud panel's list of volumes, disks and snapshots (AWS, Azure, Google Cloud): it narrows the
// list to the names holding what is typed, and says so when none does.
import { SearchBox, Text } from "@fluentui/react-components";

export function ResourceSearch({
  value,
  onChange,
  shown,
  total,
  noun,
}: {
  value: string;
  onChange: (value: string) => void;
  shown: number;
  total: number;
  noun: string;
}) {
  const searching = value.trim() !== "";
  return (
    <div className="resource-search">
      <SearchBox
        size="small"
        placeholder={`Search ${noun} by name`}
        aria-label={`Search ${noun} by name`}
        value={value}
        onChange={(_, d) => onChange(d.value)}
        dismiss={{ "aria-label": "Clear the search" }}
      />
      {searching && shown > 0 && (
        <Text size={200} className="tree-hint" role="status">
          {shown} of {total} match
        </Text>
      )}
      {searching && shown === 0 && (
        <Text size={300} weight="semibold" className="no-results" role="status">
          No results found for “{value.trim()}”
        </Text>
      )}
    </div>
  );
}
