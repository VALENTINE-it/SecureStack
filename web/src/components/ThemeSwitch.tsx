/*
 * From Uiverse.io by Madflows - https://uiverse.io/Madflows/fresh-fireant-15
 * MIT License, Copyright (c) Madflows (Folarin Lawal)
 */

import type { CSSProperties } from 'react';
import styles from './ThemeSwitch.module.css';

export interface ThemeSwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  scale?: number;
  ariaLabel?: string;
  className?: string;
}

export function ThemeSwitch({
  checked,
  onChange,
  scale = 1,
  ariaLabel = 'Toggle light and dark mode',
  className,
}: ThemeSwitchProps) {
  const wrapperStyle: (CSSProperties & Record<string, string>) | undefined =
    scale !== 1 ? { '--switch-scale': String(scale) } : undefined;

  return (
    <div
      className={`${styles.wrapper} ${className ?? ''}`.trim()}
      style={wrapperStyle}
    >
      <div className={styles.toggleSwitch}>
        <label className={styles.switchLabel}>
          <input
            type="checkbox"
            role="switch"
            className={styles.checkbox}
            checked={checked}
            onChange={(e) => onChange(e.target.checked)}
            aria-label={ariaLabel}
            aria-checked={checked}
          />
          <span className={styles.slider} aria-hidden="true" />
        </label>
      </div>
    </div>
  );
}
