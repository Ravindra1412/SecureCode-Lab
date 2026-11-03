/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.ratelimit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.util.ArrayDeque;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Thread-safe, bounded-memory rate limiting service.
 *
 * Enforces:
 * 1. Login Abuse: 5 failed attempts per 60s sliding window (6th blocked with HTTP 429).
 * 2. Concurrent Permits: Max 5 concurrent permits, admission rule inFlight < (5 - unexpiredFailures).
 * 3. Registration Flooding: 3 submissions per 60s sliding window (4th blocked with HTTP 429).
 * 4. Strict Capacity: trackerMap.size() <= 10,000 entries.
 */
@Service
public class RateLimiterService {

    private static final Logger log = LoggerFactory.getLogger(RateLimiterService.class);

    public static final int MAX_CAPACITY = 10_000;
    public static final long LOGIN_WINDOW_MILLIS = 60_000L;
    public static final long REG_WINDOW_MILLIS = 60_000L;
    public static final int MAX_LOGIN_FAILURES = 5;
    public static final int MAX_AUTH_PERMITS = 5;
    public static final int MAX_REG_SUBMISSIONS = 3;
    public static final long CAPACITY_AUDIT_COOLDOWN_MILLIS = 10_000L;

    private static final ThreadLocal<String> CURRENT_CLIENT_IP = new ThreadLocal<>();

    private final ConcurrentHashMap<String, PerIpSecurityTracker> trackerMap = new ConcurrentHashMap<>(1024);
    private final Object capacityLock = new Object();
    private volatile Clock clock;

    private final AtomicInteger peakObservedTrackers = new AtomicInteger(0);
    private volatile long lastCapacityAuditTimestamp = 0L;

    public RateLimiterService() {
        this(Clock.systemUTC());
    }

    public RateLimiterService(Clock clock) {
        this.clock = clock;
    }

    public static void setCurrentClientIp(String ip) {
        CURRENT_CLIENT_IP.set(ip);
    }

    public static String getCurrentClientIp() {
        return CURRENT_CLIENT_IP.get();
    }

    public static void clearCurrentClientIp() {
        CURRENT_CLIENT_IP.remove();
    }

    /**
     * Atomically acquires a lease on the client IP tracker.
     * Prevents eviction sweeps from removing an active tracker during request processing.
     *
     * @param clientIp sanitized client IP
     * @return TrackerLease if acquired; null if global capacity (10,000 active entries) is exhausted.
     */
    public TrackerLease acquireLease(String clientIp) {
        // 1. FAST-PATH: Non-blocking O(1) concurrent lookup for existing, attached trackers
        PerIpSecurityTracker tracker = trackerMap.get(clientIp);
        if (tracker != null) {
            synchronized (tracker) {
                if (!tracker.isDetached()) {
                    tracker.incrementLease();
                    return new TrackerLease(clientIp, tracker, this);
                }
            }
            // If detached, do not loop/spin. Fall through immediately to synchronized slow path.
        }

        // 2. SLOW-PATH: Synchronized reservation and insertion under capacityLock
        synchronized (capacityLock) {
            // Double-check under lock
            tracker = trackerMap.get(clientIp);
            if (tracker != null) {
                synchronized (tracker) {
                    if (!tracker.isDetached()) {
                        tracker.incrementLease();
                        return new TrackerLease(clientIp, tracker, this);
                    }
                }
                // If still detached under lock, cleanly remove the stale mapping
                trackerMap.remove(clientIp, tracker);
            }

            // If at capacity, attempt eviction of unleased, fully-expired trackers
            if (trackerMap.size() >= MAX_CAPACITY) {
                purgeExpiredTrackersUnderLock();
            }

            // Strict capacity boundary enforcement
            if (trackerMap.size() >= MAX_CAPACITY) {
                return null;
            }

            // Insert new tracker
            PerIpSecurityTracker newTracker = new PerIpSecurityTracker();
            newTracker.incrementLease();
            trackerMap.put(clientIp, newTracker);

            // Update continuous peak metric atomically
            int currentSize = trackerMap.size();
            peakObservedTrackers.accumulateAndGet(currentSize, Math::max);

            return new TrackerLease(clientIp, newTracker, this);
        }
    }

    void releaseLease(String clientIp, PerIpSecurityTracker tracker) {
        synchronized (tracker) {
            tracker.decrementLease();
        }
    }

    public void recordLoginFailure(String clientIp) {
        PerIpSecurityTracker tracker = trackerMap.get(clientIp);
        if (tracker != null) {
            long now = clock.millis();
            synchronized (tracker) {
                tracker.recordLoginFailure(now);
            }
        }
    }

    private void purgeExpiredTrackersUnderLock() {
        long now = clock.millis();
        long loginWindowStart = now - LOGIN_WINDOW_MILLIS;
        long regWindowStart = now - REG_WINDOW_MILLIS;

        trackerMap.entrySet().removeIf(entry -> {
            PerIpSecurityTracker t = entry.getValue();
            synchronized (t) {
                if (t.isEvictable(loginWindowStart, regWindowStart)) {
                    t.setDetached(true);
                    return true;
                }
                return false;
            }
        });
    }

    public boolean shouldAuditCapacityExhaustion() {
        long now = clock.millis();
        synchronized (capacityLock) {
            if (now - lastCapacityAuditTimestamp >= CAPACITY_AUDIT_COOLDOWN_MILLIS) {
                lastCapacityAuditTimestamp = now;
                return true;
            }
            return false;
        }
    }

    public int getTrackedIpCount() {
        return trackerMap.size();
    }

    public int getPeakObservedTrackers() {
        return peakObservedTrackers.get();
    }

    public boolean hasTracker(String clientIp) {
        return trackerMap.containsKey(clientIp);
    }

    public Clock getClock() {
        return clock;
    }

    public void setClock(Clock clock) {
        this.clock = clock;
    }

    public void reset() {
        synchronized (capacityLock) {
            trackerMap.clear();
            peakObservedTrackers.set(0);
            lastCapacityAuditTimestamp = 0L;
            clearCurrentClientIp();
        }
    }

    // =====================================================================================
    // Static Nested Classes: PerIpSecurityTracker, TrackerLease, PermitResult, RegistrationResult
    // =====================================================================================

    /**
     * State container for an individual IP address.
     * All state transitions are synchronized on the tracker instance monitor.
     */
    public static class PerIpSecurityTracker {

        private final ArrayDeque<Long> loginFailures = new ArrayDeque<>(MAX_LOGIN_FAILURES);
        private final ArrayDeque<Long> registrationSubmissions = new ArrayDeque<>(MAX_REG_SUBMISSIONS);
        private int inFlightAuthPermits = 0;
        private int activeLeases = 0;
        private boolean detached = false;

        public synchronized void incrementLease() {
            this.activeLeases++;
        }

        public synchronized void decrementLease() {
            if (this.activeLeases > 0) {
                this.activeLeases--;
            }
        }

        public synchronized int getActiveLeases() {
            return this.activeLeases;
        }

        public synchronized int getInFlightAuthPermits() {
            return this.inFlightAuthPermits;
        }

        public synchronized boolean isDetached() {
            return this.detached;
        }

        public synchronized void setDetached(boolean detached) {
            this.detached = detached;
        }

        public synchronized PermitResult tryAcquireAuthPermit(long now, long windowStart, long windowDuration) {
            // 1. Prune expired failures older than 60s
            while (!loginFailures.isEmpty() && loginFailures.peekFirst() <= windowStart) {
                loginFailures.pollFirst();
            }

            int failureCount = loginFailures.size();

            // Condition 1: 5 failures already recorded -> blocked until earliest failure expires
            if (failureCount >= MAX_LOGIN_FAILURES) {
                long earliest = loginFailures.peekFirst();
                long retryAfter = Math.max(1L, (earliest + windowDuration - now + 999L) / 1000L);
                return PermitResult.rejected(PermitResult.Reason.FAILURE_LIMIT_EXCEEDED, retryAfter);
            }

            // Condition 2: In-flight permits saturate remaining failure slots
            // Admission rule: inFlightAuthPermits < (5 - unexpiredFailures)
            int maxAllowedInFlight = MAX_AUTH_PERMITS - failureCount;
            if (inFlightAuthPermits >= maxAllowedInFlight) {
                return PermitResult.rejected(PermitResult.Reason.IN_FLIGHT_SATURATED, 2L);
            }

            inFlightAuthPermits++;
            return PermitResult.acquired();
        }

        public synchronized void releaseAuthPermit() {
            if (inFlightAuthPermits > 0) {
                inFlightAuthPermits--;
            }
        }

        public synchronized void recordLoginFailure(long now) {
            if (loginFailures.size() >= MAX_LOGIN_FAILURES) {
                loginFailures.pollFirst();
            }
            loginFailures.addLast(now);
        }

        public synchronized RegistrationResult tryConsumeRegistration(long now, long windowStart, long windowDuration) {
            while (!registrationSubmissions.isEmpty() && registrationSubmissions.peekFirst() <= windowStart) {
                registrationSubmissions.pollFirst();
            }

            if (registrationSubmissions.size() >= MAX_REG_SUBMISSIONS) {
                long earliest = registrationSubmissions.peekFirst();
                long retryAfter = Math.max(1L, (earliest + windowDuration - now + 999L) / 1000L);
                return RegistrationResult.rejected(retryAfter);
            }

            registrationSubmissions.addLast(now);
            return RegistrationResult.allowed();
        }

        public synchronized boolean isEvictable(long loginWindowStart, long regWindowStart) {
            if (activeLeases > 0 || inFlightAuthPermits > 0) {
                return false;
            }
            while (!loginFailures.isEmpty() && loginFailures.peekFirst() <= loginWindowStart) {
                loginFailures.pollFirst();
            }
            while (!registrationSubmissions.isEmpty() && registrationSubmissions.peekFirst() <= regWindowStart) {
                registrationSubmissions.pollFirst();
            }
            return loginFailures.isEmpty() && registrationSubmissions.isEmpty();
        }
    }

    /**
     * AutoCloseable lease guard ensuring active leases protect trackers from eviction sweeps.
     */
    public static class TrackerLease implements AutoCloseable {

        private final String clientIp;
        private final PerIpSecurityTracker tracker;
        private final RateLimiterService service;
        private final AtomicBoolean closed = new AtomicBoolean(false);

        public TrackerLease(String clientIp, PerIpSecurityTracker tracker, RateLimiterService service) {
            this.clientIp = clientIp;
            this.tracker = tracker;
            this.service = service;
        }

        public PermitResult tryAcquireAuthPermit(long now, long windowStart, long windowDuration) {
            return tracker.tryAcquireAuthPermit(now, windowStart, windowDuration);
        }

        public void releaseAuthPermit() {
            tracker.releaseAuthPermit();
        }

        public RegistrationResult tryConsumeRegistration(long now, long windowStart, long windowDuration) {
            return tracker.tryConsumeRegistration(now, windowStart, windowDuration);
        }

        public PerIpSecurityTracker getTracker() {
            return tracker;
        }

        public String getClientIp() {
            return clientIp;
        }

        @Override
        public void close() {
            if (closed.compareAndSet(false, true)) {
                service.releaseLease(clientIp, tracker);
            }
        }
    }

    /**
     * Outcome of an authentication permit acquisition attempt.
     */
    public static class PermitResult {

        public enum Reason {
            FAILURE_LIMIT_EXCEEDED,
            IN_FLIGHT_SATURATED
        }

        private final boolean acquired;
        private final Reason reason;
        private final long retryAfterSeconds;

        private PermitResult(boolean acquired, Reason reason, long retryAfterSeconds) {
            this.acquired = acquired;
            this.reason = reason;
            this.retryAfterSeconds = retryAfterSeconds;
        }

        public static PermitResult acquired() {
            return new PermitResult(true, null, 0L);
        }

        public static PermitResult rejected(Reason reason, long retryAfterSeconds) {
            return new PermitResult(false, reason, retryAfterSeconds);
        }

        public boolean isAcquired() {
            return acquired;
        }

        public Reason getReason() {
            return reason;
        }

        public long getRetryAfterSeconds() {
            return retryAfterSeconds;
        }
    }

    /**
     * Outcome of a registration quota consumption attempt.
     */
    public static class RegistrationResult {

        private final boolean allowed;
        private final long retryAfterSeconds;

        private RegistrationResult(boolean allowed, long retryAfterSeconds) {
            this.allowed = allowed;
            this.retryAfterSeconds = retryAfterSeconds;
        }

        public static RegistrationResult allowed() {
            return new RegistrationResult(true, 0L);
        }

        public static RegistrationResult rejected(long retryAfterSeconds) {
            return new RegistrationResult(false, retryAfterSeconds);
        }

        public boolean isAllowed() {
            return allowed;
        }

        public long getRetryAfterSeconds() {
            return retryAfterSeconds;
        }
    }
}
