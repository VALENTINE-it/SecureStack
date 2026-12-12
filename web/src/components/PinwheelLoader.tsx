/*
 * From Uiverse.io by dovatgabriel - https://uiverse.io/dovatgabriel/soft-jellyfish-12
 * MIT License, Copyright (c) dovatgabriel (Gabriel)
 */

import type { CSSProperties } from 'react';
import styles from './PinwheelLoader.module.css';

export interface PinwheelLoaderProps {
  label?: string;
  size?: number;
  color?: string;
  speed?: string;
  lineWeight?: number;
  className?: string;
}

export function PinwheelLoader({
  label,
  size,
  color,
  speed,
  lineWeight,
  className,
}: PinwheelLoaderProps) {
  const customVars: Record<string, string> = {};
  if (size !== undefined) customVars['--uib-size'] = `${size}px`;
  if (color !== undefined) customVars['--uib-color'] = color;
  if (speed !== undefined) customVars['--uib-speed'] = speed;
  if (lineWeight !== undefined) customVars['--uib-line-weight'] = `${lineWeight}px`;

  const style: (CSSProperties & Record<string, string>) | undefined =
    Object.keys(customVars).length > 0 ? customVars : undefined;

  return (
    <div
      role="status"
      aria-live="polite"
      aria-label={label ? undefined : 'Loading'}
      className={`inline-flex flex-col items-center justify-center gap-3 ${className ?? ''}`.trim()}
    >
      <div className={styles.pinwheel} style={style} aria-hidden="true">
        <div className={styles.line} />
        <div className={styles.line} />
        <div className={styles.line} />
        <div className={styles.line} />
        <div className={styles.line} />
        <div className={styles.line} />
      </div>
      {label && (
        <span className="text-sm font-medium text-[#86878d]">{label}</span>
      )}
    </div>
  );
}
