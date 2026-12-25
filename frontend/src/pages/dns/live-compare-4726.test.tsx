import { describe, expect, it } from "vitest";
import type { DNSSimulation } from "@/lib/api";
import { compareLive, parseDig } from "./liveCompare";

const DIG = `;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1
;; flags: qr aa rd; QUERY: 1, ANSWER: 2, AUTHORITY: 1, ADDITIONAL: 1

;; ANSWER SECTION:
portal.example.\t\t5\tIN\tCNAME\twww.corp.test.
www.corp.test.\t\t3600\tIN\tA\t192.0.2.20

;; AUTHORITY SECTION:
corp.test.\t\t3600\tIN\tNS\tns1.corp.test.
`;

const sim = (over: Partial<DNSSimulation>): DNSSimulation =>
  ({
    qname: "portal.example",
    qtype: "A",
    zone: null,
    disposition: "rpz",
    rcode: "NOERROR",
    answers: [
      "portal.example. 5 IN CNAME www.corp.test.",
      "www.corp.test. 3600 IN A 192.0.2.20",
    ],
    ...over,
  }) as DNSSimulation;

describe("compareLive (#4726)", () => {
  it("matches on rcode and records, ignoring TTL and authority", () => {
    expect(compareLive(sim({}), parseDig(DIG)).verdict).toBe("match");
  });

  it("reports a different record and a different rcode", () => {
    expect(
      compareLive(
        sim({ answers: ["portal.example. 5 IN A 0.0.0.0"] }),
        parseDig(DIG),
      ).verdict,
    ).toBe("differs");
    const cmp = compareLive(sim({ rcode: "NXDOMAIN" }), parseDig(DIG));
    expect(cmp.verdict).toBe("differs");
    expect(cmp.reason).toContain("NXDOMAIN");
  });

  it("does not compare what was not computed or never came back", () => {
    for (const disposition of ["recursion", "forward", "unknown"])
      expect(compareLive(sim({ disposition }), parseDig(DIG)).verdict).toBe(
        "not-compared",
      );
    expect(
      compareLive(sim({ rcode: "NO RESPONSE" }), parseDig("")).verdict,
    ).toBe("not-compared");
  });

  const txt = (stored: string, dug: string) =>
    compareLive(
      sim({ qtype: "TXT", answers: [`t.test. 60 IN TXT ${stored}`] }),
      parseDig(
        `;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; ANSWER SECTION:\nt.test.\t9\tIN\tTXT\t${dug}\n`,
      ),
    ).verdict;

  it("compares TXT by its strings, however they are escaped", () => {
    expect(txt('"abc" "d  e"', '"abc" "d  e"')).toBe("match");
    expect(txt('"say \\"hi\\"; \\\\"', '"say \\"hi\\"; \\\\"')).toBe("match");
    expect(txt('"caf\u00e9"', '"caf\\195\\169"')).toBe("match");
    // two strings are not the one string they would join into
    expect(txt('"abc" "def"', '"abcdef"')).toBe("differs");
    expect(txt('"a b"', '"a  b"')).toBe("differs");
    expect(txt('"ABC"', '"abc"')).toBe("differs");
  });

  it("compares AAAA addresses, not their spelling", () => {
    const cmp = compareLive(
      sim({ answers: ["six.test. 60 IN AAAA 2001:DB8:0:0:0:0:0:1"] }),
      parseDig(
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; ANSWER SECTION:\nsix.test.\t60\tIN\tAAAA\t2001:db8::1\n",
      ),
    );
    expect(cmp.verdict).toBe("match");
  });

  it("does not call a partly computed answer different for what it left out", () => {
    const partial = sim({
      partial: true,
      answers: ["portal.example. 5 IN CNAME www.corp.test."],
    });
    expect(compareLive(partial, parseDig(DIG)).verdict).toBe("not-compared");
    expect(
      compareLive(
        sim({ partial: true, answers: ["portal.example. 5 IN A 192.0.2.1"] }),
        parseDig(DIG),
      ).verdict,
    ).toBe("differs");
  });

  it("does not call a filtered chain different for a SERVFAIL", () => {
    const servfail = parseDig(
      ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n",
    );
    const chain = {
      partial: true,
      answers: ["portal.example. 5 IN CNAME www.corp.test."],
    };
    expect(
      compareLive(sim({ ...chain, answer_filtered: true }), servfail).verdict,
    ).toBe("not-compared");
    expect(compareLive(sim(chain), servfail).verdict).toBe("differs");
  });

  it("reports SERVFAIL as a difference and a timeout as no response", () => {
    expect(
      compareLive(
        sim({}),
        parseDig(";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n"),
      ).reason,
    ).toContain("SERVFAIL");
    expect(
      compareLive(
        sim({}),
        parseDig(";; communications error to 192.0.2.1#53: timed out\n"),
      ).verdict,
    ).toBe("not-compared");
  });
});
