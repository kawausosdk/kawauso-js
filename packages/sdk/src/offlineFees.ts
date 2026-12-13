import type { ProcessingMode } from "./generated/types.js";

export interface ClientFeeSplitInput {
  mode: ProcessingMode;
  totalFeeBps: number;
  totalFeeUnits: bigint;
  sellerXmrSubaddr: string;
  sellerPiconero: bigint;
  treasuryXmrSubaddr: string;
  treasuryErc5564Stealth: string;
  quoteXmrSubaddr?: string | undefined;
  quoteErc5564Stealth?: string | undefined;
  zkRelayerXmrSubaddr?: string | undefined;
  zkRelayerErc5564Stealth?: string | undefined;
}

export interface ClientEnforcedFeeSplit {
  lifiDistributionFees: { recipient: string; feeBps: number }[];
  relayAppFees: { recipient: string; fee: string }[];
  swapkitAffiliateBps: number;
  oxbowGroth16PublicInputs: {
    relayerAddress: string;
    relayerFeeWei: string;
    treasuryAddress: string;
    treasuryFeeWei: string;
  };
  xmrMultiOutputs: { address: string; amountPiconero: string; role: string }[];
}

export function buildClientEnforcedFeeSplit(inp: ClientFeeSplitInput): ClientEnforcedFeeSplit {
  const hasSwarm = Boolean(inp.quoteErc5564Stealth || inp.quoteXmrSubaddr);
  let quoteUnits = 0n;
  let exitUnits = 0n;
  let middleUnits = 0n;
  if (hasSwarm) {
    if (inp.mode === "stream") {
      quoteUnits = (inp.totalFeeUnits * 1500n) / 10000n;
    } else {
      quoteUnits = (inp.totalFeeUnits * 500n) / 10000n;
      exitUnits = (inp.totalFeeUnits * 1000n) / 10000n;
      middleUnits = (inp.totalFeeUnits * 250n) / 10000n;
    }
  }
  const treasuryUnits = inp.totalFeeUnits - quoteUnits - exitUnits - middleUnits;
  const totalBpsBig = BigInt(inp.totalFeeBps);
  const treasBps = inp.totalFeeUnits > 0n ? Number((totalBpsBig * treasuryUnits) / inp.totalFeeUnits) : inp.totalFeeBps;
  const nodeBps = Math.max(0, inp.totalFeeBps - treasBps);

  const lifiDistributionFees = [{ recipient: inp.treasuryErc5564Stealth, feeBps: treasBps }];
  const relayAppFees = [{ recipient: inp.treasuryErc5564Stealth, fee: String(treasBps) }];
  if (nodeBps > 0 && inp.quoteErc5564Stealth) {
    lifiDistributionFees.push({ recipient: inp.quoteErc5564Stealth, feeBps: nodeBps });
    relayAppFees.push({ recipient: inp.quoteErc5564Stealth, fee: String(nodeBps) });
  }
  const xmrMultiOutputs = [
    { address: inp.sellerXmrSubaddr, amountPiconero: inp.sellerPiconero.toString(), role: "seller" },
    { address: inp.treasuryXmrSubaddr, amountPiconero: treasuryUnits.toString(), role: "treasury" },
  ];
  if (quoteUnits > 0n && inp.quoteXmrSubaddr) {
    xmrMultiOutputs.push({ address: inp.quoteXmrSubaddr, amountPiconero: quoteUnits.toString(), role: "quote_node" });
  }
  if (exitUnits > 0n && inp.zkRelayerXmrSubaddr) {
    xmrMultiOutputs.push({ address: inp.zkRelayerXmrSubaddr, amountPiconero: exitUnits.toString(), role: "zk_exit_relayer" });
  }
  return {
    lifiDistributionFees,
    relayAppFees,
    swapkitAffiliateBps: inp.totalFeeBps,
    oxbowGroth16PublicInputs: {
      relayerAddress: inp.zkRelayerErc5564Stealth ?? inp.treasuryErc5564Stealth,
      relayerFeeWei: exitUnits.toString(),
      treasuryAddress: inp.treasuryErc5564Stealth,
      treasuryFeeWei: treasuryUnits.toString(),
    },
    xmrMultiOutputs,
  };
}
