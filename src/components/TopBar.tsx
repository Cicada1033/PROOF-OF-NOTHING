import React from 'react';
import { BtcTipBanner } from './BtcTipBanner';

export type SectionId = 'case' | 'compare' | 'forgery' | 'bounty' | 'readme';

interface TopBarProps {
  activeSection: SectionId;
  onNavigate: (section: SectionId) => void;
  onVerifyAllClick: () => void;
}

const NAV_ITEMS: Array<{ id: SectionId; label: string }> = [
  { id: 'case', label: 'The Story' },
  { id: 'compare', label: 'Compare Live' },
  { id: 'forgery', label: 'Seed Lab' },
  { id: 'bounty', label: 'Evidence' },
  { id: 'readme', label: 'Releases' },
];

export const TopBar: React.FC<TopBarProps> = ({
  activeSection,
  onNavigate,
  onVerifyAllClick,
}) => {
  return (
    <header className="sticky top-0 z-40 bg-[#F9F8F5]/95 backdrop-blur-sm border-b border-[#DFDCD4]">
      <BtcTipBanner />

      <div className="max-w-[1200px] mx-auto px-4 sm:px-6 h-12 sm:h-14 flex items-center justify-between gap-4 sm:gap-8">
        <button
          type="button"
          onClick={() => onNavigate('case')}
          className="font-editorial text-base sm:text-lg font-bold tracking-tight text-[#111317] whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#1D4ED8]"
        >
          PROOF-OF-NOTHING
        </button>

        <nav
          aria-label="Primary sections"
          className="hidden md:flex items-center gap-6 text-sm font-medium text-[#5A606B]"
        >
          {NAV_ITEMS.map((item) => {
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`py-1 whitespace-nowrap shrink-0 cursor-pointer transition-colors duration-150 border-b-2 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#1D4ED8] ${
                  isActive
                    ? 'text-[#111317] border-[#1D4ED8]'
                    : 'border-transparent hover:text-[#111317] hover:border-[#DFDCD4]'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center shrink-0">
          <button
            type="button"
            onClick={onVerifyAllClick}
            className="px-3.5 py-1.5 text-xs sm:text-sm font-semibold text-white bg-[#1D4ED8] hover:bg-[#1E40AF] rounded-md transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#1D4ED8]"
          >
            Test Fake vs. Real
          </button>
        </div>
      </div>

      <nav
        aria-label="Mobile sections"
        className="md:hidden border-t border-[#DFDCD4] px-4 py-1.5 flex items-center gap-4 overflow-x-auto text-xs font-medium text-[#5A606B]"
      >
        {NAV_ITEMS.map((item) => {
          const isActive = activeSection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onNavigate(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`py-0.5 whitespace-nowrap shrink-0 cursor-pointer border-b-2 ${
                isActive
                  ? 'text-[#111317] border-[#1D4ED8]'
                  : 'border-transparent text-[#5A606B]'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </nav>
    </header>
  );
};
