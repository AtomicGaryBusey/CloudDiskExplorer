/** The product's icon, in the drawing made for small sizes: the same as public/favicon.svg. Its violet cannot be told from the
 * title bar's blue, so it stands on white in every theme. Decoration: the name is beside it. */
export function ProductIcon() {
  return (
    <svg className="product-icon" viewBox="0 0 128 128" aria-hidden="true" focusable="false">
      <path fill="#8668CC" d="M72.84 16.57 A51 51 0 1 0 111.23 60.72 L77.91 64.23 A17.5 17.5 0 1 1 64.74 49.07 L72.84 16.57 Z" />
      <path fill="#DC5E16" d="M118.49 49.44 A51 51 0 0 0 85.03 10.94 L74.13 42.62 A17.5 17.5 0 0 1 85.61 55.83 L118.49 49.44 Z" />
    </svg>
  );
}
