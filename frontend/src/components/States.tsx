import type { ReactNode } from 'react';
import { Loader2 } from 'lucide-react';

export function LoadingState({ message = 'Loading...' }: { message?: string }) {
  return (
    <div className="flex flex-col items-center justify-center py-16 gap-3">
      <Loader2 size={28} className="text-primary animate-spin" />
      <p className="text-sm text-[#8b9bb4]">{message}</p>
    </div>
  );
}

export function ErrorState({ message }: { message: string }) {
  return (
    <div className="card p-6 flex flex-col items-center justify-center text-center gap-2 border-error/20">
      <div className="w-10 h-10 rounded-full bg-error/10 flex items-center justify-center text-error text-lg font-bold">
        !
      </div>
      <p className="text-sm text-error font-medium">Something went wrong</p>
      <p className="text-xs text-[#8b9bb4] max-w-sm">{message}</p>
    </div>
  );
}

interface EmptyStateProps {
  icon: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}

export function EmptyState({ icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="card p-10 flex flex-col items-center justify-center text-center gap-3">
      <div className="w-14 h-14 rounded-2xl bg-white/5 flex items-center justify-center text-[#5a6a82]">
        {icon}
      </div>
      <h3 className="text-base font-semibold text-[#e6edf5]">{title}</h3>
      <p className="text-sm text-[#8b9bb4] max-w-md">{description}</p>
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}
