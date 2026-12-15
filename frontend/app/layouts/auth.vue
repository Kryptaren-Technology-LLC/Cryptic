<template>
  <div class="cryptic-auth">
    <div class="cryptic-auth__panel">
      <div class="cryptic-auth__brand">
        <CrypticLogo kind="wordmark" />
        <p class="cryptic-auth__tagline">Zero Trust erişim konsolu</p>
      </div>

      <KryptarenCard>
        <slot />
      </KryptarenCard>

      <p class="cryptic-auth__tagline">
        Cryptic · Kryptaren Technology
      </p>
    </div>
  </div>
</template>
