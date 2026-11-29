(() => {
  'use strict';

  const CLIENT_TIMEOUT_MS = 20000;
  const MAX_AMOUNT = 1000000;
  const MAX_COMMENT_LENGTH = 200;

  const statusBadge = document.getElementById('status-badge');
  const invalidState = document.getElementById('invalid-state');
  const invalidReason = document.getElementById('invalid-reason');
  const paymentSection = document.getElementById('payment-section');
  const displayPaytm = document.getElementById('display-paytm');
  const displayAmount = document.getElementById('display-amount');
  const displayComment = document.getElementById('display-comment');
  const displayReference = document.getElementById('display-reference');
  const confirmNotice = document.getElementById('confirm-notice');
  const errorBanner = document.getElementById('error-banner');
  const errorMessage = document.getElementById('error-message');
  const confirmBtn = document.getElementById('confirm-btn');
  const confirmBtnText = document.getElementById('confirm-btn-text');
  const confirmSpinner = document.getElementById('confirm-spinner');
  const responseSection = document.getElementById('response-section');
  const responseTitle = document.getElementById('response-title');
  const responseStatus = document.getElementById('response-status');
  const responseContentType = document.getElementById('response-content-type');
  const rawResponse = document.getElementById('raw-response');
  const emptyResponseNote = document.getElementById('empty-response-note');
  const copyBtn = document.getElementById('copy-btn');

  let requestParams = null;
  let idempotencyKey = '';
  let isSubmitting = false;
  let isCompleted = false;
  let finalButtonText = 'Request Dispatched';
  let lastRawText = '';

  function generateIdempotencyKey() {
    if (window.crypto && typeof window.crypto.randomUUID === 'function') {
      return window.crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
      window.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i += 1) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function setStatusBadge(label, variant) {
    statusBadge.textContent = label;
    statusBadge.className = 'badge badge-' + variant;
  }

  function showInvalidState(message) {
    setStatusBadge('Invalid Parameters', 'error');
    invalidReason.textContent = message;
    invalidState.classList.remove('hidden');
    paymentSection.classList.add('hidden');
  }

  function showErrorBanner(message) {
    errorMessage.textContent = message;
    errorBanner.classList.remove('hidden');
  }

  function hideErrorBanner() {
    errorMessage.textContent = '';
    errorBanner.classList.add('hidden');
  }

  function validateParams(searchParams) {
    const rawPaytm = searchParams.get('paytm');
    const rawAmount = searchParams.get('amount');
    const rawComment = searchParams.get('comment');

    if (rawPaytm === null && rawAmount === null && rawComment === null) {
      return {
        valid: false,
        error: 'No payment parameters were detected in the URL.'
      };
    }

    const paytm = (rawPaytm || '').trim();
    if (!paytm) {
      return { valid: false, error: 'Missing required "paytm" parameter.' };
    }
    if (!/^\d{6,15}$/.test(paytm)) {
      return {
        valid: false,
        error: 'The "paytm" parameter must contain 6 to 15 digits only.'
      };
    }

    const amount = (rawAmount || '').trim();
    if (!amount) {
      return { valid: false, error: 'Missing required "amount" parameter.' };
    }
    if (!/^(?:0|[1-9]\d*)(?:\.\d{1,2})?$/.test(amount)) {
      return {
        valid: false,
        error: 'The "amount" parameter must be a valid positive number with up to 2 decimal places.'
      };
    }

    const numericAmount = Number(amount);
    if (!Number.isFinite(numericAmount) || numericAmount <= 0 || numericAmount > MAX_AMOUNT) {
      return {
        valid: false,
        error: 'The "amount" parameter must be greater than 0 and at most ' + MAX_AMOUNT + '.'
      };
    }

    const comment = rawComment === null ? '' : rawComment.trim();
    if (comment.length > MAX_COMMENT_LENGTH) {
      return {
        valid: false,
        error: 'The "comment" parameter must not exceed ' + MAX_COMMENT_LENGTH + ' characters.'
      };
    }
    if (/[\x00-\x1F\x7F]/.test(comment)) {
      return {
        valid: false,
        error: 'The "comment" parameter contains unsupported control characters.'
      };
    }

    return {
      valid: true,
      data: { paytm, amount, comment }
    };
  }

  function setLoadingState(loading) {
    if (loading) {
      confirmBtn.disabled = true;
      confirmSpinner.classList.remove('hidden');
      confirmBtnText.textContent = 'Processing Payment...';
      setStatusBadge('Processing', 'processing');
    } else {
      confirmSpinner.classList.add('hidden');
      if (isCompleted) {
        confirmBtn.disabled = true;
        confirmBtnText.textContent = finalButtonText;
      } else {
        confirmBtn.disabled = false;
        confirmBtnText.textContent = 'Retry Payment';
      }
    }
  }

  function isCloudflareHtmlBody(rawBody, contentType) {
    const lowerBody = rawBody.slice(0, 4096).toLowerCase();
    const lowerType = (contentType || '').toLowerCase();
    if (!lowerType.includes('text/html') && !lowerBody.includes('<!doctype html')) {
      return false;
    }
    return (
      lowerBody.includes('<title>just a moment...</title>') ||
      lowerBody.includes('attention required! | cloudflare') ||
      lowerBody.includes('/cdn-cgi/challenge-platform') ||
      lowerBody.includes('cf-browser-verification')
    );
  }

  function formatRawJson(rawBody) {
    const trimmed = rawBody.trim();
    if (!trimmed) {
      return { text: '', isJson: false };
    }

    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        return {
          text: JSON.stringify(parsed, null, 2),
          isJson: true
        };
      } catch (_err) {
        return { text: rawBody, isJson: false };
      }
    }

    return { text: rawBody, isJson: false };
  }

  function renderRawResponse(statusCode, contentType, rawBody, isGateway, isCloudflareBlocked) {
    const formatted = formatRawJson(rawBody);
    lastRawText = formatted.text;
    responseSection.classList.remove('hidden');

    if (isCloudflareBlocked) {
      responseTitle.textContent = 'Cloudflare Challenge Response (Raw HTML)';
    } else if (isGateway) {
      responseTitle.textContent = formatted.isJson ? 'Gateway Raw JSON Response' : 'Gateway Raw Response';
    } else {
      responseTitle.textContent = 'Backend Raw JSON Response';
    }

    responseStatus.textContent = 'HTTP ' + statusCode;
    responseStatus.className = 'meta-pill';
    if (statusCode >= 200 && statusCode < 300 && !isCloudflareBlocked) {
      responseStatus.classList.add('meta-pill-ok');
    } else if (statusCode >= 400 && statusCode < 500) {
      responseStatus.classList.add('meta-pill-warn');
    } else {
      responseStatus.classList.add('meta-pill-err');
    }

    const cleanType = formatted.isJson
      ? 'application/json'
      : (contentType ? contentType.split(';')[0].trim() : 'unknown');
    responseContentType.textContent = cleanType;

    rawResponse.textContent = formatted.text;
    if (formatted.text.length === 0) {
      emptyResponseNote.classList.remove('hidden');
    } else {
      emptyResponseNote.classList.add('hidden');
    }
  }

  async function submitPayment() {
    if (isSubmitting || isCompleted || !requestParams) {
      return;
    }

    isSubmitting = true;
    hideErrorBanner();
    setLoadingState(true);

    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => controller.abort(), CLIENT_TIMEOUT_MS);

    const postBody = new URLSearchParams();
    postBody.set('paytm', requestParams.paytm);
    postBody.set('amount', requestParams.amount);
    postBody.set('comment', requestParams.comment);

    try {
      const response = await fetch('/api/send', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
          Accept: 'application/json, text/plain, */*',
          'X-Requested-With': 'XMLHttpRequest',
          'X-Idempotency-Key': idempotencyKey
        },
        body: postBody.toString(),
        cache: 'no-store',
        credentials: 'same-origin',
        signal: controller.signal
      });

      const responseSource = response.headers.get('X-Response-Source');
      const upstreamBlocked = response.headers.get('X-Upstream-Blocked');
      const contentType = response.headers.get('Content-Type') || '';
      const rawBody = await response.text();

      if (responseSource === 'gateway') {
        const cloudflareBlocked =
          upstreamBlocked === 'cloudflare' ||
          ((response.status === 403 || response.status === 503) &&
            isCloudflareHtmlBody(rawBody, contentType));

        isCompleted = true;
        confirmNotice.classList.add('hidden');
        renderRawResponse(response.status, contentType, rawBody, true, cloudflareBlocked);

        if (cloudflareBlocked) {
          finalButtonText = 'Blocked by Cloudflare (HTTP ' + response.status + ')';
          showErrorBanner(
            'Cloudflare blocked this server-side GET request with HTTP ' +
              response.status +
              '. Direct browser calls pass Cloudflare JS checks, while Vercel server requests require VSV Gateway to disable Cloudflare bot challenges on /Api/api.php or whitelist your server IP.'
          );
          setStatusBadge('Cloudflare Blocked (HTTP ' + response.status + ')', 'error');
        } else if (response.ok) {
          finalButtonText = 'Request Dispatched';
          setStatusBadge('Gateway Responded (HTTP ' + response.status + ')', 'success');
        } else {
          finalButtonText = 'Gateway Failed (HTTP ' + response.status + ')';
          showErrorBanner(
            'Gateway returned HTTP ' +
              response.status +
              '. The request was not accepted as successful.'
          );
          setStatusBadge('Gateway HTTP ' + response.status, 'error');
        }
        return;
      }

      let proxyError = 'Request failed with HTTP status ' + response.status + '.';
      if (rawBody) {
        try {
          const parsed = JSON.parse(rawBody);
          if (parsed && typeof parsed.error === 'string' && parsed.error.trim()) {
            proxyError = parsed.error.trim();
          }
        } catch (_err) {
          proxyError = rawBody;
        }
        renderRawResponse(response.status, contentType, rawBody, false, false);
      }

      if (response.status === 409) {
        isCompleted = true;
        finalButtonText = 'Duplicate Request Blocked';
      }

      showErrorBanner(proxyError);
      setStatusBadge('Request Rejected (HTTP ' + response.status + ')', 'error');
    } catch (error) {
      if (error && error.name === 'AbortError') {
        showErrorBanner('The request timed out before a response was received. Avoid resending immediately without verifying payment status.');
        setStatusBadge('Timed Out', 'error');
      } else {
        showErrorBanner('Network error while contacting the backend service. Check your connection and try again.');
        setStatusBadge('Network Error', 'error');
      }
    } finally {
      window.clearTimeout(timeoutId);
      isSubmitting = false;
      setLoadingState(false);
    }
  }

  async function copyRawResponse() {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(lastRawText);
      } else {
        const helper = document.createElement('textarea');
        helper.value = lastRawText;
        helper.setAttribute('readonly', '');
        helper.style.position = 'fixed';
        helper.style.opacity = '0';
        document.body.appendChild(helper);
        helper.select();
        document.execCommand('copy');
        document.body.removeChild(helper);
      }
      copyBtn.textContent = 'Copied';
      window.setTimeout(() => {
        copyBtn.textContent = 'Copy';
      }, 1800);
    } catch (_err) {
      copyBtn.textContent = 'Copy Failed';
      window.setTimeout(() => {
        copyBtn.textContent = 'Copy';
      }, 1800);
    }
  }

  function init() {
    const searchParams = new URLSearchParams(window.location.search);
    const result = validateParams(searchParams);

    if (!result.valid) {
      showInvalidState(result.error);
      return;
    }

    requestParams = result.data;
    idempotencyKey = generateIdempotencyKey();

    displayPaytm.textContent = requestParams.paytm;
    displayAmount.textContent = requestParams.amount;
    displayComment.textContent = requestParams.comment ? requestParams.comment : '—';
    displayReference.textContent = idempotencyKey.slice(0, 12);

    paymentSection.classList.remove('hidden');
    confirmNotice.classList.add('hidden');

    confirmBtn.addEventListener('click', submitPayment);
    copyBtn.addEventListener('click', copyRawResponse);

    submitPayment();
  }

  init();
})();
