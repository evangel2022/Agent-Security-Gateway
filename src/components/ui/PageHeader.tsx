import type { ReactNode } from 'react';
import { DemoTag } from './Badge';

export interface PageHeaderProps {
  title: string;
  description?: string;
  eyebrow?: string;
  actions?: ReactNode;
  meta?: ReactNode;
  demo?: boolean;
}

export function PageHeader({ title, description, eyebrow, actions, meta, demo = true }: PageHeaderProps) {
  return (
    <header className="page-header">
      <div className="page-header__main">
        {eyebrow && <p className="page-header__eyebrow">{eyebrow}</p>}
        <div className="page-header__title-row">
          <h1 className="page-header__title">{title}</h1>
          {demo && <DemoTag />}
        </div>
        {description && <p className="page-header__description">{description}</p>}
        {meta && <div className="page-header__meta">{meta}</div>}
      </div>
      {actions && <div className="page-header__actions">{actions}</div>}
    </header>
  );
}
