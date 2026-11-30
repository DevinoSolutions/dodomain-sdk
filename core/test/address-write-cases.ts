import type { SessionRecord } from "../src/records.ts";

interface AddressWriteCase {
  name: string;
  requested: SessionRecord[];
  existing: { name: string; type: string; value: string }[];
  conflict: boolean;
  writes: number;
}

const ipv4: SessionRecord = { type: "A", host: "@", value: "192.0.2.10" };
const ipv6: SessionRecord = { type: "AAAA", host: "@", value: "2001:db8::10" };
const present = [ipv4, ipv6].map((record) => ({
  name: "app",
  type: record.type,
  value: record.value,
}));

// MOCK zone snapshots shared by the adapter regressions; no DNS or provider I/O.
export const addressWriteCases: AddressWriteCase[] = [
  {
    name: "A beside foreign AAAA refuses before writing",
    requested: [ipv4],
    existing: [present[1]!],
    conflict: true,
    writes: 0,
  },
  {
    name: "AAAA beside foreign A refuses before writing",
    requested: [ipv6],
    existing: [present[0]!],
    conflict: true,
    writes: 0,
  },
  {
    name: "matching A and AAAA are already present",
    requested: [ipv4, ipv6],
    existing: present,
    conflict: false,
    writes: 0,
  },
  {
    name: "a matching A does not hide a foreign AAAA",
    requested: [ipv4],
    existing: present,
    conflict: true,
    writes: 0,
  },
  {
    name: "a complete requested set still refuses an extra foreign address",
    requested: [ipv4, ipv6],
    existing: [...present, { name: "app", type: "AAAA", value: "2001:db8::99" }],
    conflict: true,
    writes: 0,
  },
  {
    name: "a partial requested address set can be completed",
    requested: [ipv4, ipv6],
    existing: [present[0]!],
    conflict: false,
    writes: 1,
  },
  {
    name: "addresses at unrelated names do not block writes",
    requested: [ipv4],
    existing: [{ ...present[1]!, name: "other" }],
    conflict: false,
    writes: 1,
  },
  {
    name: "an existing CNAME still refuses an address",
    requested: [ipv4],
    existing: [{ name: "app", type: "CNAME", value: "old.example.net" }],
    conflict: true,
    writes: 0,
  },
  {
    name: "a requested CNAME still refuses an address",
    requested: [{ type: "CNAME", host: "@", value: "new.example.net" }],
    existing: [present[0]!],
    conflict: true,
    writes: 0,
  },
];
