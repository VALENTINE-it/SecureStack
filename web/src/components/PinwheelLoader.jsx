/*
 * From Uiverse.io by dovatgabriel - https://uiverse.io/dovatgabriel/soft-jellyfish-12
 * MIT License, Copyright (c) dovatgabriel (Gabriel)
 */
import styles from './PinwheelLoader.module.css';
export function PinwheelLoader({ label, size, color, speed, lineWeight, className, }) {
    const customVars = {};
    if (size !== undefined)
        customVars['--uib-size'] = `${size}px`;
    if (color !== undefined)
        customVars['--uib-color'] = color;
    if (speed !== undefined)
        customVars['--uib-speed'] = speed;
    if (lineWeight !== undefined)
        customVars['--uib-line-weight'] = `${lineWeight}px`;
    const style = Object.keys(customVars).length > 0 ? customVars : undefined;
    return (<div role="status" aria-live="polite" aria-label={label ? undefined : 'Loading'} className={`inline-flex flex-col items-center justify-center gap-3 ${className ?? ''}`.trim()}>
      <div className={styles.pinwheel} style={style} aria-hidden="true">
        <div className={styles.line}/>
        <div className={styles.line}/>
        <div className={styles.line}/>
        <div className={styles.line}/>
        <div className={styles.line}/>
        <div className={styles.line}/>
      </div>
      {label && (<span className="text-sm font-medium text-[#50665d]">{label}</span>)}
    </div>);
}
