// The Wallet route: the shared wallet, in this site's frame, with eXcalibur's
// X-influencer names and marks on the top-up tiles and the credit tranches.

import { Wallet } from "@tollbooth-dpyc/web/react";
import { decorateTile, decorateTranche } from "../lib/tiles";

export default function WalletPage() {
  return (
    <div className="max-w-[90rem] mx-auto px-4 py-6">
      <Wallet decorateTile={decorateTile} decorateTranche={decorateTranche} />
    </div>
  );
}
