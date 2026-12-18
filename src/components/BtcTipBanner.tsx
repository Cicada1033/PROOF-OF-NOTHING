import React, { useMemo, useState } from 'react';
import { Check, CheckCircle2, Copy, ShieldAlert } from 'lucide-react';
import {
  ARCHITECT_BTC_ADDRESS,
  ARCHITECT_HANDLE,
  validateBase58CheckBtcAddress,
} from '../crypto/btcAddress';

export const BtcTipBanner: React.FC = () => {
  const [copied, setCopied] = useState(false);

  const validation = useMemo(
    () => validateBase58CheckBtcAddress(ARCHITECT_BTC_ADDRESS),
    []
  );

  const handleCopy = async () => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(ARCHITECT_BTC_ADDRESS);
      } else {
        throw new Error('Clipboard API unavailable');
      }
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = ARCHITECT_BTC_ADDRESS;
      textarea.setAttribute('readonly', '');
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      textarea.remove();
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div
      role="region"
      aria-label="Architect BTC tip banner"
      data-testid="btc-tip-banner"
      className="bg-[#111317] text-[#F9F8F5] border-b border-[#272A33] text-[11px] sm:text-xs"
    >
      <div className="max-w-[1200px] mx-auto px-3 sm:px-6 py-1.5 flex items-center justify-between gap-2 sm:gap-4 overflow-x-auto">
        <div className="flex items-center gap-2 sm:gap-3 min-w-0 shrink-0">
          <span className="font-mono uppercase tracking-wider text-[#9CA3AF] whitespace-nowrap">
            Architect:{' '}
            <strong className="text-white font-semibold" data-testid="architect-credit">
              {ARCHITECT_HANDLE}
            </strong>
          </span>
          <span aria-hidden="true" className="text-[#4B5563]">
            ·
          </span>
          <span className="font-mono text-[#D1D5DB] whitespace-nowrap hidden sm:inline">
            BTC Tip:
          </span>
          <code
            data-testid="btc-tip-address"
            className="font-mono text-white font-semibold tracking-tight select-all whitespace-nowrap"
          >
            {ARCHITECT_BTC_ADDRESS}
          </code>
        </div>

        <div className="flex items-center gap-2 sm:gap-3 shrink-0">
          {validation.valid ? (
            <span
              data-testid="btc-validation-status"
              title={`Version ${validation.versionByteHex} (${validation.network} ${validation.addressType}) · Hash160 ${validation.hash160Hex} · Checksum ${validation.checksumHex}`}
              className="hidden md:inline-flex items-center gap-1 font-mono text-[#86EFAC] whitespace-nowrap"
            >
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>
                Base58Check VALID · {validation.versionByteHex} · {validation.checksumHex}
              </span>
            </span>
          ) : (
            <span
              data-testid="btc-validation-status"
              className="inline-flex items-center gap-1 font-mono text-[#FCA5A5] whitespace-nowrap"
            >
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>Base58Check INVALID</span>
            </span>
          )}

          <button
            type="button"
            onClick={handleCopy}
            data-testid="btc-copy-btn"
            aria-label={`Copy BTC tip address ${ARCHITECT_BTC_ADDRESS}`}
            className="inline-flex items-center gap-1 px-2 py-0.5 font-mono text-[11px] font-semibold text-[#111317] bg-[#F9F8F5] hover:bg-[#E5E7EB] rounded transition-colors duration-100 cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#93C5FD]"
          >
            {copied ? (
              <>
                <Check className="w-3 h-3 text-[#15803D]" aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3 h-3" aria-hidden="true" />
                <span>Copy BTC</span>
              </>
            )}
          </button>
        </div>
      </div>
    </div>
  );
};
