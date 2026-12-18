/*
 * From Uiverse.io by Madflows - https://uiverse.io/Madflows/fresh-fireant-15
 * MIT License, Copyright (c) Madflows (Folarin Lawal)
 */
import styles from './ThemeSwitch.module.css';
export function ThemeSwitch({ checked, onChange, scale = 1, ariaLabel = 'Toggle light and dark mode', className, }) {
    const wrapperStyle = scale !== 1 ? { '--switch-scale': String(scale) } : undefined;
    return (<div className={`${styles.wrapper} ${className ?? ''}`.trim()} style={wrapperStyle}>
      <div className={styles.toggleSwitch}>
        <label className={styles.switchLabel}>
          <input type="checkbox" role="switch" className={styles.checkbox} checked={checked} onChange={(e) => onChange(e.target.checked)} aria-label={ariaLabel} aria-checked={checked}/>
          <span className={styles.slider} aria-hidden="true"/>
        </label>
      </div>
    </div>);
}
