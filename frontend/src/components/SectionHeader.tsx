import type { ReactNode } from 'react';

interface SectionHeaderProps {
  title: string;
  description?: string;
  icon?: ReactNode;
  actions?: ReactNode;
}

export function SectionHeader({ title, description, icon, actions }: SectionHeaderProps) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between mb-6">
      <div className="flex items-center gap-3">
        {icon && (
          <div className="flex items-center justify-center rounded-lg bg-primary/10 text-primary p-2">
            {icon}
          </div>
        )}
        <div>
          <h1 className="text-xl font-bold text-[#e6edf5]">{title}</h1>
          {description && <p className="text-sm text-[#8b9bb4] mt-0.5">{description}</p>}
        </div>
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}
