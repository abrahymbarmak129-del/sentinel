// Dev-only: renders the Defense page without Supabase login so it can be previewed against the gateway.
import { createRoot } from 'react-dom/client';
import './index.css';
import { DefensePage } from '@/pages/DefensePage';
const t = new URLSearchParams(location.search).get('t'); if (t) sessionStorage.setItem('sentinel_ctl', t);
createRoot(document.getElementById('root')!).render(<div style={{ padding: 24, maxWidth: 1200, margin: '0 auto' }}><DefensePage /></div>);
